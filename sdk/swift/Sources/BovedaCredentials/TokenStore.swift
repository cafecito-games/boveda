// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// In-memory bearer token manager enforcing single-flight refresh, `max_expires_at` renewal
/// boundaries, and credential invalidation transitions.
///
/// Access tokens live strictly in memory inside this actor and are never written to disk,
/// `UserDefaults`, or the Keychain.
public actor TokenStore: AuthSession {
    private struct CachedToken: Sendable {
        let accessToken: AccessToken
        let expiresAt: Date
        let maxExpiresAt: Date
        let identityID: String
        let identityName: String
    }

    private let profileID: UUID
    private let clientID: String
    private let authAPI: any AuthAPIProtocol
    private let credentialStore: any CredentialStoreProtocol
    private let cachePurger: (any CachePurging)?
    private let onInvalidated: (@Sendable () async -> Void)?
    private let refreshSkew: TimeInterval
    private let clock: @Sendable () -> Date

    private var cachedToken: CachedToken?
    private var state: AuthState = .unauthenticated
    private var inFlightRefreshTask: Task<AccessToken, any Error>?
    private var sessionGeneration: UInt64 = 0

    public init(
        profileID: UUID,
        clientID: String,
        authAPI: any AuthAPIProtocol,
        credentialStore: any CredentialStoreProtocol,
        cachePurger: (any CachePurging)? = nil,
        onInvalidated: (@Sendable () async -> Void)? = nil,
        refreshSkew: TimeInterval = 60,
        clock: @escaping @Sendable () -> Date = { Date() },
        initialToken: TokenResponse? = nil
    ) {
        self.profileID = profileID
        self.clientID = clientID
        self.authAPI = authAPI
        self.credentialStore = credentialStore
        self.cachePurger = cachePurger
        self.onInvalidated = onInvalidated
        self.refreshSkew = max(0, refreshSkew)
        self.clock = clock

        if let initialToken {
            self.cachedToken = CachedToken(
                accessToken: initialToken.accessToken,
                expiresAt: initialToken.expiresAt,
                maxExpiresAt: initialToken.maxExpiresAt,
                identityID: initialToken.identityID,
                identityName: initialToken.identityName
            )
            self.state = .authenticated(
                identityID: initialToken.identityID,
                identityName: initialToken.identityName,
                expiresAt: initialToken.expiresAt,
                maxExpiresAt: initialToken.maxExpiresAt
            )
        }
    }

    /// Seeds an already-minted token strictly in memory (for example immediately after enrollment).
    public func seedToken(_ response: TokenResponse) {
        applyTokenResponse(response)
    }

    public func currentToken() async throws -> AccessToken {
        if state == .invalidated {
            throw BovedaError.credentialInvalidated
        }

        let now = clock()
        if let cached = cachedToken, isTokenFresh(cached, at: now) {
            return cached.accessToken
        }

        if let existingTask = inFlightRefreshTask {
            return try await existingTask.value
        }

        let snapshot = cachedToken
        let generation = sessionGeneration
        let task = Task<AccessToken, any Error> {
            try await self.performRefresh(existing: snapshot, generation: generation)
        }
        inFlightRefreshTask = task
        return try await task.value
    }

    public func invalidateAccessToken() async {
        sessionGeneration &+= 1
        inFlightRefreshTask?.cancel()
        inFlightRefreshTask = nil
        cachedToken = nil
        if state != .invalidated {
            state = .unauthenticated
        }
    }

    /// Transitions the session directly into `.invalidated`, clears the in-memory token,
    /// purges cached metadata, and notifies the invalidation callback.
    public func markCredentialInvalidated() async {
        await transitionToInvalidated()
    }

    public func whoami() async throws -> WhoAmI {
        let token = try await currentToken()
        do {
            return try await authAPI.whoami(accessToken: token)
        } catch BovedaError.unauthorized {
            await invalidateAccessToken()
            let refreshedToken = try await currentToken()
            do {
                return try await authAPI.whoami(accessToken: refreshedToken)
            } catch BovedaError.unauthorized {
                await transitionToInvalidated()
                throw BovedaError.credentialInvalidated
            }
        }
    }

    public func revokeCurrentToken() async throws {
        sessionGeneration &+= 1
        inFlightRefreshTask?.cancel()
        inFlightRefreshTask = nil

        let tokenToRevoke = cachedToken?.accessToken
        cachedToken = nil
        state = .unauthenticated

        var revokeError: (any Error)?
        if let tokenToRevoke {
            do {
                try await authAPI.revokeToken(accessToken: tokenToRevoke)
            } catch {
                revokeError = error
            }
        }

        if let revokeError {
            try? await cachePurger?.purge(profileID: profileID)
            throw revokeError
        }

        try await cachePurger?.purge(profileID: profileID)
    }

    public func authState() async -> AuthState {
        state
    }

    public func logout() async throws {
        sessionGeneration &+= 1
        inFlightRefreshTask?.cancel()
        inFlightRefreshTask = nil
        cachedToken = nil
        state = .unauthenticated
        try await cachePurger?.purge(profileID: profileID)
    }

    private func isTokenFresh(_ token: CachedToken, at now: Date) -> Bool {
        now.addingTimeInterval(refreshSkew) < token.expiresAt && now < token.maxExpiresAt
    }

    private func performRefresh(existing: CachedToken?, generation: UInt64) async throws -> AccessToken {
        defer {
            if sessionGeneration == generation {
                inFlightRefreshTask = nil
            }
        }

        let now = clock()
        if let existing, now < existing.maxExpiresAt {
            do {
                let renewed = try await authAPI.renewToken(accessToken: existing.accessToken)
                guard generation == sessionGeneration else {
                    throw state == .invalidated ? BovedaError.credentialInvalidated : BovedaError.unauthorized
                }
                applyTokenResponse(renewed)
                return renewed.accessToken
            } catch BovedaError.unauthorized {
                // Renewal rejected (expired or revoked); fall back to full Universal Auth login.
            }
        }

        let secret = try await loadSecretForLogin()
        let response: TokenResponse
        do {
            response = try await authAPI.universalLogin(clientID: clientID, clientSecret: secret)
        } catch BovedaError.unauthorized {
            await transitionToInvalidated()
            throw BovedaError.credentialInvalidated
        }

        guard generation == sessionGeneration else {
            throw state == .invalidated ? BovedaError.credentialInvalidated : BovedaError.unauthorized
        }

        applyTokenResponse(response)
        return response.accessToken
    }

    private func loadSecretForLogin() async throws -> ClientSecret {
        let maybeSecret: ClientSecret?
        do {
            maybeSecret = try await credentialStore.loadClientSecret(forProfileID: profileID)
        } catch BovedaError.credentialInvalidated {
            await transitionToInvalidated()
            throw BovedaError.credentialInvalidated
        }

        guard let secret = maybeSecret, !secret.isEmpty else {
            await transitionToInvalidated()
            throw BovedaError.credentialInvalidated
        }
        return secret
    }

    private func applyTokenResponse(_ response: TokenResponse) {
        cachedToken = CachedToken(
            accessToken: response.accessToken,
            expiresAt: response.expiresAt,
            maxExpiresAt: response.maxExpiresAt,
            identityID: response.identityID,
            identityName: response.identityName
        )
        state = .authenticated(
            identityID: response.identityID,
            identityName: response.identityName,
            expiresAt: response.expiresAt,
            maxExpiresAt: response.maxExpiresAt
        )
    }

    private func transitionToInvalidated() async {
        sessionGeneration &+= 1
        inFlightRefreshTask?.cancel()
        inFlightRefreshTask = nil
        cachedToken = nil
        state = .invalidated
        try? await cachePurger?.purge(profileID: profileID)
        await onInvalidated?()
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Provides valid short-lived bearer tokens to the API authentication middleware.
public protocol AuthTokenProvider: Sendable {
    func validAccessToken() async throws -> AccessToken
    func invalidateAccessToken() async
}

/// Low-level remote authentication endpoints consumed by token managers without depending on `BovedaAPI`.
public protocol AuthAPIProtocol: Sendable {
    func universalLogin(clientID: String, clientSecret: ClientSecret) async throws -> TokenResponse
    func oidcLogin(identityID: String, jwt: String) async throws -> TokenResponse
    func renewToken(accessToken: AccessToken) async throws -> TokenResponse
    func revokeToken(accessToken: AccessToken) async throws
    func whoami(accessToken: AccessToken) async throws -> WhoAmI
}

/// High-level authenticated session contract used by presentation and app layers.
public protocol AuthSession: AuthTokenProvider {
    func currentToken() async throws -> AccessToken
    func whoami() async throws -> WhoAmI
    func revokeCurrentToken() async throws
    func authState() async -> AuthState
    func logout() async throws
}

public extension AuthSession {
    func validAccessToken() async throws -> AccessToken {
        try await currentToken()
    }
}

/// Platform biometric gate protecting secret reveal and destructive operations.
public protocol BiometricGate: Sendable {
    func authenticate(reason: String) async throws
}

/// Platform clipboard service supporting expiring, local-only sensitive copies.
public protocol ClipboardService: Sendable {
    func copySensitive(_ value: SecretValue, expiresAfter: TimeInterval) async
    func copyText(_ text: String) async
}

public extension ClipboardService {
    func copySensitive(_ value: SecretValue, expiresAfter: TimeInterval = 60) async {
        await copySensitive(value, expiresAfter: expiresAfter)
    }
}

/// Secret-free diagnostic ring buffer capturing HTTP request correlation IDs, status codes, and timings.
public protocol DiagnosticsRecorder: Sendable {
    func record(_ diagnostic: RequestDiagnostic) async
    func recentDiagnostics(limit: Int) async -> [RequestDiagnostic]
    func clear() async
}

public extension DiagnosticsRecorder {
    func recentDiagnostics(limit: Int = 100) async -> [RequestDiagnostic] {
        await recentDiagnostics(limit: limit)
    }
}

/// Persistent store for non-sensitive enrolled server profiles.
public protocol ServerProfileStoreProtocol: Sendable {
    func listProfiles() async throws -> [ServerProfile]
    func activeProfile() async throws -> ServerProfile?
    func saveProfile(_ profile: ServerProfile, setActive: Bool) async throws
    func setActiveProfile(id: UUID) async throws
    func removeProfile(id: UUID) async throws
}

/// Purges locally cached metadata on sign-out, credential invalidation, or profile removal.
public protocol CachePurging: Sendable {
    func purgeAll() async throws
    func purge(profileID: UUID) async throws
}

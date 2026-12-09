// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaCredentials
import BovedaTestSupport
import Foundation
import Testing

private final class MutableClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    init(_ start: Date) {
        self.current = start
    }

    func now() -> Date {
        lock.withLock { current }
    }

    func set(_ date: Date) {
        lock.withLock { current = date }
    }
}

private actor ReasonRecorder {
    private(set) var reasons: [CredentialInvalidationReason] = []

    func record(_ reason: CredentialInvalidationReason) {
        reasons.append(reason)
    }
}

@Suite("TokenStoreTests")
struct TokenStoreTests {
    private static func makeToken(
        _ raw: String,
        expiresAt: Date,
        maxExpiresAt: Date,
        identityID: String = "cid_ios_1"
    ) -> TokenResponse {
        TokenResponse(
            accessToken: AccessToken(raw),
            tokenType: "Bearer",
            expiresAt: expiresAt,
            maxExpiresAt: maxExpiresAt,
            identityID: identityID,
            identityName: "iOS Test Device"
        )
    }

    private static func fetchConcurrently(
        count: Int,
        from store: TokenStore
    ) async throws -> [AccessToken] {
        try await withThrowingTaskGroup(of: AccessToken.self) { group in
            for _ in 0..<count {
                group.addTask {
                    try await store.currentToken()
                }
            }
            var collected: [AccessToken] = []
            for try await token in group {
                collected.append(token)
            }
            return collected
        }
    }

    @Test("100 concurrent callers against missing token trigger exactly one universalLogin")
    func singleFlightLoginWith100ConcurrentCallers() async throws {
        let profileID = UUID()
        let baseDate = Date(timeIntervalSince1970: 1_700_000_000)
        let clock = MutableClock(baseDate)

        let authAPI = FakeAuthAPI()
        await authAPI.setLoginHandler { clientID, _ in
            try await Task.sleep(for: .milliseconds(30))
            return Self.makeToken(
                "bvd_tok_single_flight",
                expiresAt: baseDate.addingTimeInterval(900),
                maxExpiresAt: baseDate.addingTimeInterval(7200),
                identityID: clientID
            )
        }

        let credentialStore = InMemoryCredentialStore(
            initialSecrets: [profileID: ClientSecret("bvd_cs_secret_123")]
        )
        let tokenStore = TokenStore(
            profileID: profileID,
            clientID: "cid_ios_1",
            authAPI: authAPI,
            credentialStore: credentialStore,
            clock: { clock.now() }
        )

        let tokens = try await Self.fetchConcurrently(count: 100, from: tokenStore)

        #expect(tokens.count == 100)
        #expect(tokens.allSatisfy { $0 == AccessToken("bvd_tok_single_flight") })
        #expect(await authAPI.universalLoginCount == 1)
        #expect(await authAPI.renewTokenCount == 0)
        #expect(await credentialStore.loadCount == 1)
    }

    @Test("100 concurrent callers against expiring token trigger exactly one renewToken")
    func singleFlightRenewWith100ConcurrentCallers() async throws {
        let profileID = UUID()
        let baseDate = Date(timeIntervalSince1970: 1_700_000_000)
        let clock = MutableClock(baseDate)

        let initialToken = Self.makeToken(
            "bvd_tok_initial",
            expiresAt: baseDate.addingTimeInterval(30),
            maxExpiresAt: baseDate.addingTimeInterval(3600)
        )

        let authAPI = FakeAuthAPI()
        await authAPI.setRenewHandler { _ in
            try await Task.sleep(for: .milliseconds(30))
            return Self.makeToken(
                "bvd_tok_renewed",
                expiresAt: baseDate.addingTimeInterval(900),
                maxExpiresAt: baseDate.addingTimeInterval(3600)
            )
        }

        let credentialStore = InMemoryCredentialStore(
            initialSecrets: [profileID: ClientSecret("bvd_cs_secret_123")]
        )
        let tokenStore = TokenStore(
            profileID: profileID,
            clientID: "cid_ios_1",
            authAPI: authAPI,
            credentialStore: credentialStore,
            refreshSkew: 60,
            clock: { clock.now() },
            initialToken: initialToken
        )

        let tokens = try await Self.fetchConcurrently(count: 100, from: tokenStore)

        #expect(tokens.count == 100)
        #expect(tokens.allSatisfy { $0 == AccessToken("bvd_tok_renewed") })
        #expect(await authAPI.renewTokenCount == 1)
        #expect(await authAPI.universalLoginCount == 0)
    }

    @Test("Token lifetime uses renewToken within maxExpiresAt and universalLogin beyond maxExpiresAt")
    func tokenLifetimeRules() async throws {
        let profileID = UUID()
        let start = Date(timeIntervalSince1970: 1_700_000_000)
        let clock = MutableClock(start)
        let authAPI = FakeAuthAPI()
        await authAPI.setLoginHandler { clientID, _ in
            let now = clock.now()
            return Self.makeToken(
                "bvd_tok_login_\(Int(now.timeIntervalSince1970))",
                expiresAt: now.addingTimeInterval(600),
                maxExpiresAt: now.addingTimeInterval(1800),
                identityID: clientID
            )
        }
        await authAPI.setRenewHandler { _ in
            let now = clock.now()
            return Self.makeToken(
                "bvd_tok_renew_\(Int(now.timeIntervalSince1970))",
                expiresAt: now.addingTimeInterval(600),
                maxExpiresAt: start.addingTimeInterval(1800)
            )
        }

        let tokenStore = TokenStore(
            profileID: profileID,
            clientID: "cid_ios_1",
            authAPI: authAPI,
            credentialStore: InMemoryCredentialStore(initialSecrets: [profileID: ClientSecret("bvd_cs_123")]),
            refreshSkew: 60,
            clock: { clock.now() }
        )

        let first = try await tokenStore.currentToken()
        #expect(await authAPI.universalLoginCount == 1)

        clock.set(start.addingTimeInterval(300))
        #expect(try await tokenStore.currentToken() == first)
        #expect(await authAPI.renewTokenCount == 0)

        clock.set(start.addingTimeInterval(550))
        let renewed = try await tokenStore.currentToken()
        #expect(renewed != first)
        #expect(await authAPI.renewTokenCount == 1)
        #expect(await authAPI.universalLoginCount == 1)

        clock.set(start.addingTimeInterval(1800))
        let relogged = try await tokenStore.currentToken()
        #expect(relogged != renewed)
        #expect(await authAPI.renewTokenCount == 1)
        #expect(await authAPI.universalLoginCount == 2)
    }
}

extension TokenStoreTests {
    @Test("401 on universalLogin transitions to serverRejected invalidated state with server detail and stops retrying")
    func unauthorizedLoginTransitionsToInvalidated() async throws {
        let profileID = UUID()
        let detail = "unauthorized: invalid client credentials"
        let expectedReason = CredentialInvalidationReason.serverRejected(detail: detail)
        let authAPI = FakeAuthAPI()
        await authAPI.setLoginHandler { _, _ in
            throw BovedaError.unauthorized(detail: detail)
        }

        let credentialStore = InMemoryCredentialStore(
            initialSecrets: [profileID: ClientSecret("bvd_cs_expired")]
        )
        let purger = InMemoryCachePurger()
        let recorder = ReasonRecorder()

        let tokenStore = TokenStore(
            profileID: profileID,
            clientID: "cid_ios_1",
            authAPI: authAPI,
            credentialStore: credentialStore,
            cachePurger: purger,
            onInvalidated: { reason in await recorder.record(reason) }
        )

        await #expect(throws: BovedaError.credentialInvalidated(reason: expectedReason)) {
            _ = try await tokenStore.currentToken()
        }

        #expect(await tokenStore.authState() == .invalidated(expectedReason))
        #expect(await purger.purgedProfileIDs == [profileID])
        #expect(await recorder.reasons == [expectedReason])
        #expect(await authAPI.universalLoginCount == 1)

        await #expect(throws: BovedaError.credentialInvalidated(reason: expectedReason)) {
            _ = try await tokenStore.currentToken()
        }
        #expect(await authAPI.universalLoginCount == 1)
    }

    @Test("403 forbidden on universalLogin fails immediately with server detail without invalidating credentials")
    func forbiddenLoginFailsWithoutInvalidatingCredentials() async throws {
        let profileID = UUID()
        let reason = "forbidden: identity is restricted to private listener (network_scope=private_only)"
        let authAPI = FakeAuthAPI()
        await authAPI.setLoginHandler { _, _ in
            throw BovedaError.forbidden(reason: reason)
        }

        let credentialStore = InMemoryCredentialStore(
            initialSecrets: [profileID: ClientSecret("bvd_cs_valid")]
        )
        let purger = InMemoryCachePurger()
        let recorder = ReasonRecorder()

        let tokenStore = TokenStore(
            profileID: profileID,
            clientID: "cid_ios_1",
            authAPI: authAPI,
            credentialStore: credentialStore,
            cachePurger: purger,
            onInvalidated: { invalidationReason in await recorder.record(invalidationReason) }
        )

        await #expect(throws: BovedaError.forbidden(reason: reason)) {
            _ = try await tokenStore.currentToken()
        }

        #expect(await tokenStore.authState() == .unauthenticated)
        #expect(await purger.purgedProfileIDs.isEmpty)
        #expect(await recorder.reasons.isEmpty)
        #expect(await authAPI.universalLoginCount == 1)
    }

    @Test("Keychain biometricInvalidated transitions state to biometricInvalidated and purges cache")
    func keychainInvalidationTransitionsState() async throws {
        let profileID = UUID()
        let authAPI = FakeAuthAPI()
        let credentialStore = InMemoryCredentialStore()
        await credentialStore.setPersistentLoadError(.credentialInvalidated(reason: .biometricInvalidated))
        let purger = InMemoryCachePurger()
        let recorder = ReasonRecorder()

        let tokenStore = TokenStore(
            profileID: profileID,
            clientID: "cid_ios_1",
            authAPI: authAPI,
            credentialStore: credentialStore,
            cachePurger: purger,
            onInvalidated: { reason in await recorder.record(reason) }
        )

        await #expect(throws: BovedaError.credentialInvalidated(reason: .biometricInvalidated)) {
            _ = try await tokenStore.currentToken()
        }

        #expect(await tokenStore.authState() == .invalidated(.biometricInvalidated))
        #expect(await purger.purgedProfileIDs == [profileID])
        #expect(await recorder.reasons == [.biometricInvalidated])
        #expect(await authAPI.universalLoginCount == 0)
    }

    @Test("Missing Keychain secret transitions state to missingCredential rather than biometricInvalidated")
    func missingKeychainSecretTransitionsToMissingCredential() async throws {
        let profileID = UUID()
        let authAPI = FakeAuthAPI()
        let credentialStore = InMemoryCredentialStore()
        let purger = InMemoryCachePurger()
        let recorder = ReasonRecorder()

        let tokenStore = TokenStore(
            profileID: profileID,
            clientID: "cid_ios_1",
            authAPI: authAPI,
            credentialStore: credentialStore,
            cachePurger: purger,
            onInvalidated: { reason in await recorder.record(reason) }
        )

        await #expect(throws: BovedaError.credentialInvalidated(reason: .missingCredential)) {
            _ = try await tokenStore.currentToken()
        }

        #expect(await tokenStore.authState() == .invalidated(.missingCredential))
        #expect(await purger.purgedProfileIDs == [profileID])
        #expect(await recorder.reasons == [.missingCredential])
        #expect(await authAPI.universalLoginCount == 0)
    }

    @Test("revokeCurrentToken and logout clear in-memory token and purge cache")
    func revokeAndLogoutClearStateAndPurgeCache() async throws {
        let profileID = UUID()
        let authAPI = FakeAuthAPI()
        let credentialStore = InMemoryCredentialStore(
            initialSecrets: [profileID: ClientSecret("bvd_cs_secret_123")]
        )
        let purger = InMemoryCachePurger()

        let tokenStore = TokenStore(
            profileID: profileID,
            clientID: "cid_ios_1",
            authAPI: authAPI,
            credentialStore: credentialStore,
            cachePurger: purger
        )

        _ = try await tokenStore.currentToken()
        if case .authenticated = await tokenStore.authState() {
            // Expected authenticated state.
        } else {
            Issue.record("Expected authenticated state after login.")
        }

        try await tokenStore.revokeCurrentToken()
        #expect(await authAPI.revokeTokenCount == 1)
        #expect(await tokenStore.authState() == .unauthenticated)
        #expect(await purger.purgedProfileIDs == [profileID])

        _ = try await tokenStore.currentToken()
        try await tokenStore.logout()
        #expect(await tokenStore.authState() == .unauthenticated)
        #expect(await purger.purgedProfileIDs == [profileID, profileID])
    }
}

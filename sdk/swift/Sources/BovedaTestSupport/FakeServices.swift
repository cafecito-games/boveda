// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Thread-safe fake conforming to `AuthAPIProtocol` with call counters for concurrency tests.
public actor FakeAuthAPI: AuthAPIProtocol {
    public private(set) var universalLoginCount = 0
    public private(set) var oidcLoginCount = 0
    public private(set) var renewTokenCount = 0
    public private(set) var revokeTokenCount = 0
    public private(set) var whoamiCount = 0

    private var loginHandler: (@Sendable (String, ClientSecret) async throws -> TokenResponse)?
    private var renewHandler: (@Sendable (AccessToken) async throws -> TokenResponse)?
    private var revokeHandler: (@Sendable (AccessToken) async throws -> Void)?
    private var whoamiResponse: WhoAmI
    private var tokenSequence = 0

    public init(
        whoamiResponse: WhoAmI = WhoAmI(
            identityID: "boveda-ios-test",
            identityName: "Test iOS Device",
            authType: .universal,
            authMethod: "universal",
            isAdmin: true,
            networkScope: NetworkScope.any.rawValue,
            listener: "workload"
        )
    ) {
        self.whoamiResponse = whoamiResponse
    }

    public func setLoginHandler(_ handler: (@Sendable (String, ClientSecret) async throws -> TokenResponse)?) {
        self.loginHandler = handler
    }

    public func setRenewHandler(_ handler: (@Sendable (AccessToken) async throws -> TokenResponse)?) {
        self.renewHandler = handler
    }

    public func setRevokeHandler(_ handler: (@Sendable (AccessToken) async throws -> Void)?) {
        self.revokeHandler = handler
    }

    public func setWhoAmIResponse(_ response: WhoAmI) {
        self.whoamiResponse = response
    }

    public func universalLogin(clientID: String, clientSecret: ClientSecret) async throws -> TokenResponse {
        universalLoginCount += 1
        if let loginHandler {
            return try await loginHandler(clientID, clientSecret)
        }
        tokenSequence += 1
        let now = Date()
        return TokenResponse(
            accessToken: AccessToken("bvd_tok_fake_login_\(tokenSequence)"),
            tokenType: "Bearer",
            expiresAt: now.addingTimeInterval(900),
            maxExpiresAt: now.addingTimeInterval(7200),
            identityID: clientID,
            identityName: whoamiResponse.identityName
        )
    }

    public func oidcLogin(identityID: String, jwt: String) async throws -> TokenResponse {
        oidcLoginCount += 1
        tokenSequence += 1
        let now = Date()
        return TokenResponse(
            accessToken: AccessToken("bvd_tok_fake_oidc_\(tokenSequence)"),
            tokenType: "Bearer",
            expiresAt: now.addingTimeInterval(900),
            maxExpiresAt: now.addingTimeInterval(7200),
            identityID: identityID,
            identityName: whoamiResponse.identityName
        )
    }

    public func renewToken(accessToken: AccessToken) async throws -> TokenResponse {
        renewTokenCount += 1
        if let renewHandler {
            return try await renewHandler(accessToken)
        }
        tokenSequence += 1
        let now = Date()
        return TokenResponse(
            accessToken: AccessToken("bvd_tok_fake_renew_\(tokenSequence)"),
            tokenType: "Bearer",
            expiresAt: now.addingTimeInterval(900),
            maxExpiresAt: now.addingTimeInterval(7200),
            identityID: whoamiResponse.identityID,
            identityName: whoamiResponse.identityName
        )
    }

    public func revokeToken(accessToken: AccessToken) async throws {
        revokeTokenCount += 1
        if let revokeHandler {
            try await revokeHandler(accessToken)
        }
    }

    public func whoami(accessToken: AccessToken) async throws -> WhoAmI {
        whoamiCount += 1
        return whoamiResponse
    }
}

/// Thread-safe fake conforming to `AuthSession` and `AuthTokenProvider`.
public actor FakeAuthSession: AuthSession {
    public private(set) var revokeCount = 0
    public private(set) var logoutCount = 0
    public private(set) var invalidateCount = 0

    private var token: AccessToken?
    private var whoamiResponse: WhoAmI
    private var state: AuthState
    private var nextError: BovedaError?

    public init(
        token: AccessToken? = AccessToken("bvd_tok_fake_session"),
        whoamiResponse: WhoAmI = WhoAmI(
            identityID: "boveda-ios-test",
            identityName: "Test iOS Device",
            authType: .universal,
            authMethod: "universal",
            isAdmin: true,
            networkScope: NetworkScope.any.rawValue,
            listener: "workload",
            policies: [
                PolicyRule(
                    effect: .allow,
                    projects: ["*"],
                    environments: ["*"],
                    paths: ["/**"],
                    actions: ["list", "read", "write", "delete", "admin"]
                ),
            ]
        ),
        state: AuthState? = nil
    ) {
        self.token = token
        self.whoamiResponse = whoamiResponse
        if let state {
            self.state = state
        } else if token != nil {
            let now = Date()
            self.state = .authenticated(
                identityID: whoamiResponse.identityID,
                identityName: whoamiResponse.identityName,
                expiresAt: now.addingTimeInterval(900),
                maxExpiresAt: now.addingTimeInterval(7200)
            )
        } else {
            self.state = .unauthenticated
        }
    }

    public func setToken(_ token: AccessToken?) {
        self.token = token
    }

    public func setState(_ state: AuthState) {
        self.state = state
    }

    public func setWhoAmI(_ response: WhoAmI) {
        self.whoamiResponse = response
    }

    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    public func currentToken() async throws -> AccessToken {
        if let error = nextError {
            nextError = nil
            throw error
        }
        guard let token else {
            throw BovedaError.unauthorized()
        }
        return token
    }

    public func invalidateAccessToken() async {
        invalidateCount += 1
        token = nil
        state = .invalidated(.serverRejected(detail: nil))
    }

    public func whoami() async throws -> WhoAmI {
        if let error = nextError {
            nextError = nil
            throw error
        }
        return whoamiResponse
    }

    public func revokeCurrentToken() async throws {
        if let error = nextError {
            nextError = nil
            throw error
        }
        revokeCount += 1
        token = nil
        state = .unauthenticated
    }

    public func authState() async -> AuthState {
        state
    }

    public func logout() async throws {
        if let error = nextError {
            nextError = nil
            throw error
        }
        logoutCount += 1
        token = nil
        state = .unauthenticated
    }
}

/// Thread-safe fake conforming to `BiometricGate`.
public actor FakeBiometricGate: BiometricGate {
    public private(set) var recordedReasons: [String] = []
    private var errorToThrow: BovedaError?

    public init(errorToThrow: BovedaError? = nil) {
        self.errorToThrow = errorToThrow
    }

    public func setErrorToThrow(_ error: BovedaError?) {
        self.errorToThrow = error
    }

    public func authenticate(reason: String) async throws {
        recordedReasons.append(reason)
        if let errorToThrow {
            throw errorToThrow
        }
    }
}

/// Thread-safe fake conforming to `ClipboardService`.
public actor FakeClipboardService: ClipboardService {
    public struct SensitiveCopyRecord: Sendable, Equatable {
        public let value: SecretValue
        public let expiresAfter: TimeInterval
    }

    public private(set) var sensitiveCopies: [SensitiveCopyRecord] = []
    public private(set) var textCopies: [String] = []

    public init() {}

    public func copySensitive(_ value: SecretValue, expiresAfter: TimeInterval) async {
        sensitiveCopies.append(SensitiveCopyRecord(value: value, expiresAfter: expiresAfter))
    }

    public func copyText(_ text: String) async {
        textCopies.append(text)
    }
}

/// Thread-safe bounded ring buffer conforming to `DiagnosticsRecorder`.
public actor InMemoryDiagnosticsRecorder: DiagnosticsRecorder {
    private let capacity: Int
    private var buffer: [RequestDiagnostic] = []

    public init(capacity: Int = 200) {
        self.capacity = max(1, capacity)
    }

    public func record(_ diagnostic: RequestDiagnostic) async {
        buffer.append(diagnostic)
        if buffer.count > capacity {
            buffer.removeFirst(buffer.count - capacity)
        }
    }

    public func recentDiagnostics(limit: Int) async -> [RequestDiagnostic] {
        guard limit > 0 else {
            return []
        }
        return Array(buffer.suffix(limit).reversed())
    }

    public func clear() async {
        buffer.removeAll()
    }
}

/// Thread-safe fake conforming to `ServerProfileStoreProtocol`.
public actor InMemoryServerProfileStore: ServerProfileStoreProtocol {
    private var profiles: [ServerProfile]
    private var activeID: UUID?

    public init(initialProfiles: [ServerProfile] = [], activeProfileID: UUID? = nil) {
        self.profiles = initialProfiles
        self.activeID = activeProfileID ?? initialProfiles.first?.id
    }

    public func listProfiles() async throws -> [ServerProfile] {
        profiles
    }

    public func activeProfile() async throws -> ServerProfile? {
        guard let activeID else {
            return nil
        }
        return profiles.first { $0.id == activeID }
    }

    public func saveProfile(_ profile: ServerProfile, setActive: Bool) async throws {
        if let existingIndex = profiles.firstIndex(where: { $0.id == profile.id }) {
            profiles[existingIndex] = profile
        } else {
            profiles.append(profile)
        }
        if setActive || activeID == nil {
            activeID = profile.id
        }
    }

    public func setActiveProfile(id: UUID) async throws {
        guard profiles.contains(where: { $0.id == id }) else {
            throw BovedaError.notFound
        }
        activeID = id
    }

    public func removeProfile(id: UUID) async throws {
        guard let index = profiles.firstIndex(where: { $0.id == id }) else {
            throw BovedaError.notFound
        }
        profiles.remove(at: index)
        if activeID == id {
            activeID = profiles.first?.id
        }
    }
}

/// Thread-safe fake conforming to `CachePurging`.
public actor InMemoryCachePurger: CachePurging {
    public private(set) var purgeAllCount = 0
    public private(set) var purgedProfileIDs: [UUID] = []

    public init() {}

    public func purgeAll() async throws {
        purgeAllCount += 1
    }

    public func purge(profileID: UUID) async throws {
        purgedProfileIDs.append(profileID)
    }
}

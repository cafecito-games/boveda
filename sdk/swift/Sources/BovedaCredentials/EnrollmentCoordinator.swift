// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Secret-free preview produced after validating server reachability and initial authentication
/// for a scanned QR enrollment payload.
public struct EnrollmentPreview: Sendable, Equatable {
    public let baseURL: URL
    public let identityID: String
    public let clientID: String
    public let name: String
    public let health: ServerHealth
    public let whoami: WhoAmI

    public init(
        baseURL: URL,
        identityID: String,
        clientID: String,
        name: String,
        health: ServerHealth,
        whoami: WhoAmI
    ) {
        self.baseURL = baseURL
        self.identityID = identityID
        self.clientID = clientID
        self.name = name
        self.health = health
        self.whoami = whoami
    }
}

/// Secret-free result returned after completing device enrollment.
///
/// The one-time `ClientSecret` and initial `AccessToken` are deliberately omitted so callers
/// cannot accidentally retain or log enrollment credentials.
public struct EnrollmentResult: Sendable, Equatable {
    public let profile: ServerProfile
    public let health: ServerHealth
    public let whoami: WhoAmI

    public init(
        profile: ServerProfile,
        health: ServerHealth,
        whoami: WhoAmI
    ) {
        self.profile = profile
        self.health = health
        self.whoami = whoami
    }
}

/// Orchestrates QR payload validation, `/v1/healthz` reachability verification, initial Universal
/// Auth login + `/v1/auth/whoami`, and persistence of the `ServerProfile` and Keychain
/// `ClientSecret`.
///
/// Uses factory closures for `ServerStatusRepository` and `AuthAPIProtocol` so `BovedaCredentials`
/// stays decoupled from `BovedaAPI`.
public struct EnrollmentCoordinator: Sendable {
    private static let healthyStatuses: Set<String> = ["ok", "ready", "healthy"]

    private let profileStore: any ServerProfileStoreProtocol
    private let credentialStore: any CredentialStoreProtocol
    private let makeStatusRepository: @Sendable (URL) -> any ServerStatusRepository
    private let makeAuthAPI: @Sendable (URL) -> any AuthAPIProtocol
    private let now: @Sendable () -> Date
    private let makeProfileID: @Sendable () -> UUID

    public init(
        profileStore: any ServerProfileStoreProtocol,
        credentialStore: any CredentialStoreProtocol,
        makeStatusRepository: @escaping @Sendable (URL) -> any ServerStatusRepository,
        makeAuthAPI: @escaping @Sendable (URL) -> any AuthAPIProtocol,
        now: @escaping @Sendable () -> Date = { Date() },
        makeProfileID: @escaping @Sendable () -> UUID = { UUID() }
    ) {
        self.profileStore = profileStore
        self.credentialStore = credentialStore
        self.makeStatusRepository = makeStatusRepository
        self.makeAuthAPI = makeAuthAPI
        self.now = now
        self.makeProfileID = makeProfileID
    }

    /// Parses and validates a QR enrollment JSON string.
    public func parsePayload(from qrString: String) throws -> EnrollmentPayload {
        try EnrollmentPayload.decode(from: qrString)
    }

    /// Parses and validates raw UTF-8 JSON bytes from a QR enrollment payload.
    public func parsePayload(from qrData: Data) throws -> EnrollmentPayload {
        try EnrollmentPayload.decode(from: qrData)
    }

    /// Verifies server health (`/v1/healthz`), authenticates via Universal Auth, and loads
    /// `/v1/auth/whoami` without persisting credentials yet.
    public func verify(payload: EnrollmentPayload) async throws -> EnrollmentPreview {
        let statusRepository = makeStatusRepository(payload.baseURL)
        let health = try await statusRepository.healthz()
        guard Self.healthyStatuses.contains(health.status.lowercased()) else {
            throw BovedaError.serverUnavailable
        }

        let authAPI = makeAuthAPI(payload.baseURL)
        let tokenResponse = try await authAPI.universalLogin(
            clientID: payload.clientID,
            clientSecret: payload.clientSecret
        )
        let whoami = try await authAPI.whoami(accessToken: tokenResponse.accessToken)

        return EnrollmentPreview(
            baseURL: payload.baseURL,
            identityID: payload.identityID,
            clientID: payload.clientID,
            name: payload.name,
            health: health,
            whoami: whoami
        )
    }

    /// Persists the biometric-gated client secret in the credential store and saves the
    /// non-sensitive `ServerProfile` in the profile store.
    public func completeEnrollment(
        payload: EnrollmentPayload,
        setActive: Bool = true
    ) async throws -> ServerProfile {
        let profile = ServerProfile(
            id: makeProfileID(),
            name: payload.name,
            baseURL: payload.baseURL,
            identityID: payload.identityID,
            clientID: payload.clientID,
            createdAt: now()
        )

        try await credentialStore.saveClientSecret(payload.clientSecret, forProfileID: profile.id)
        do {
            try await profileStore.saveProfile(profile, setActive: setActive)
        } catch {
            try? await credentialStore.deleteClientSecret(forProfileID: profile.id)
            throw error
        }

        return profile
    }

    /// Executes the full enrollment flow from a QR JSON string: parse, verify health + login +
    /// whoami, persist profile + Keychain secret, and return a secret-free result.
    public func enroll(from qrString: String, setActive: Bool = true) async throws -> EnrollmentResult {
        let payload = try parsePayload(from: qrString)
        return try await enroll(payload: payload, setActive: setActive)
    }

    /// Executes the full enrollment flow from raw QR JSON bytes.
    public func enroll(from qrData: Data, setActive: Bool = true) async throws -> EnrollmentResult {
        let payload = try parsePayload(from: qrData)
        return try await enroll(payload: payload, setActive: setActive)
    }

    /// Executes verification and persistence for an already-decoded `EnrollmentPayload`.
    public func enroll(payload: EnrollmentPayload, setActive: Bool = true) async throws -> EnrollmentResult {
        let preview = try await verify(payload: payload)
        let profile = try await completeEnrollment(payload: payload, setActive: setActive)
        return EnrollmentResult(profile: profile, health: preview.health, whoami: preview.whoami)
    }
}

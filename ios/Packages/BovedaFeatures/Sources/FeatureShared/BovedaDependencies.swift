// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Preview result returned after verifying server health and authenticating an enrollment QR payload.
public nonisolated struct EnrollmentVerification: Sendable, Equatable {
    public let health: ServerHealth
    public let whoami: WhoAmI

    public init(health: ServerHealth, whoami: WhoAmI) {
        self.health = health
        self.whoami = whoami
    }
}

/// Service contract used by `FeatureEnrollment` so it never imports `BovedaAPI` or `BovedaCredentials`.
public protocol EnrollmentServicing: Sendable {
    /// Verifies `/v1/healthz` reachability and runs an initial login + `/v1/auth/whoami` without persisting yet.
    func verify(payload: EnrollmentPayload) async throws -> EnrollmentVerification

    /// Persists the server profile and biometric-gated Keychain credential, then returns the created profile.
    func completeEnrollment(payload: EnrollmentPayload) async throws -> ServerProfile
}

/// Dependency container injected into feature modules by the app target's composition root.
///
/// Every property is a `BovedaCore` protocol so feature modules remain decoupled from networking,
/// Keychain, and SwiftData implementations.
public nonisolated struct BovedaDependencies: Sendable {
    public let secrets: any SecretsRepository
    public let folders: any FoldersRepository
    public let projects: any ProjectsRepository
    public let identities: any IdentitiesRepository
    public let audit: any AuditRepository
    public let policy: any PolicyRepository
    public let status: any ServerStatusRepository
    public let backup: any BackupRepository
    public let authSession: any AuthSession
    public let biometricGate: any BiometricGate
    public let clipboard: any ClipboardService
    public let diagnostics: any DiagnosticsRecorder
    public let profiles: any ServerProfileStoreProtocol
    public let cachePurger: any CachePurging
    public let enrollmentService: any EnrollmentServicing
    public let onCredentialInvalidated: @Sendable (CredentialInvalidationReason) async -> Void
    public let onProfileChanged: @Sendable (UUID?) async -> Void

    public init(
        secrets: any SecretsRepository,
        folders: any FoldersRepository,
        projects: any ProjectsRepository,
        identities: any IdentitiesRepository,
        audit: any AuditRepository,
        policy: any PolicyRepository,
        status: any ServerStatusRepository,
        backup: any BackupRepository,
        authSession: any AuthSession,
        biometricGate: any BiometricGate,
        clipboard: any ClipboardService,
        diagnostics: any DiagnosticsRecorder,
        profiles: any ServerProfileStoreProtocol,
        cachePurger: any CachePurging,
        enrollmentService: any EnrollmentServicing,
        onCredentialInvalidated: @escaping @Sendable (CredentialInvalidationReason) async -> Void = { _ in },
        onProfileChanged: @escaping @Sendable (UUID?) async -> Void = { _ in }
    ) {
        self.secrets = secrets
        self.folders = folders
        self.projects = projects
        self.identities = identities
        self.audit = audit
        self.policy = policy
        self.status = status
        self.backup = backup
        self.authSession = authSession
        self.biometricGate = biometricGate
        self.clipboard = clipboard
        self.diagnostics = diagnostics
        self.profiles = profiles
        self.cachePurger = cachePurger
        self.enrollmentService = enrollmentService
        self.onCredentialInvalidated = onCredentialInvalidated
        self.onProfileChanged = onProfileChanged
    }
}

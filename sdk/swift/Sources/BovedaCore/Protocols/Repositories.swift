// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Repository protocol for reading, mutating, and rolling back secrets.
public protocol SecretsRepository: Sendable {
    func listSecrets(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool,
        includeValues: Bool
    ) async throws -> [SecretRecord]

    /// Fetches the authoritative secret list, bypassing any cache-first read path.
    func refreshSecrets(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool,
        includeValues: Bool
    ) async throws -> [SecretRecord]

    func getSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        version: Int?
    ) async throws -> SecretRecord

    func putSecret(
        project: String,
        environment: String,
        name: String,
        input: PutSecretInput
    ) async throws -> SecretMetadata

    func deleteSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String
    ) async throws

    func listSecretVersions(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        includeValues: Bool
    ) async throws -> SecretVersionList

    func rollbackSecret(
        project: String,
        environment: String,
        name: String,
        input: RollbackSecretInput
    ) async throws -> SecretMetadata
}

public extension SecretsRepository {
    func refreshSecrets(
        project: String,
        environment: String,
        path: SecretPath = .root,
        recursive: Bool = false,
        includeValues: Bool = false
    ) async throws -> [SecretRecord] {
        try await listSecrets(
            project: project,
            environment: environment,
            path: path,
            recursive: recursive,
            includeValues: includeValues
        )
    }

    func listSecrets(
        project: String,
        environment: String,
        path: SecretPath = .root,
        recursive: Bool = false,
        includeValues: Bool = false
    ) async throws -> [SecretRecord] {
        try await listSecrets(
            project: project,
            environment: environment,
            path: path,
            recursive: recursive,
            includeValues: includeValues
        )
    }

    func getSecret(
        project: String,
        environment: String,
        path: SecretPath = .root,
        name: String,
        version: Int? = nil
    ) async throws -> SecretRecord {
        try await getSecret(
            project: project,
            environment: environment,
            path: path,
            name: name,
            version: version
        )
    }

    func deleteSecret(
        project: String,
        environment: String,
        path: SecretPath = .root,
        name: String
    ) async throws {
        try await deleteSecret(
            project: project,
            environment: environment,
            path: path,
            name: name
        )
    }

    func listSecretVersions(
        project: String,
        environment: String,
        path: SecretPath = .root,
        name: String,
        includeValues: Bool = false
    ) async throws -> SecretVersionList {
        try await listSecretVersions(
            project: project,
            environment: environment,
            path: path,
            name: name,
            includeValues: includeValues
        )
    }
}

/// Repository protocol for browsing, creating, and deleting secret folders.
public protocol FoldersRepository: Sendable {
    func listFolders(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws -> [Folder]

    /// Fetches the authoritative folder list, bypassing any cache-first read path.
    func refreshFolders(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws -> [Folder]

    func createFolder(
        project: String,
        environment: String,
        path: SecretPath
    ) async throws -> Folder

    func deleteFolder(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws
}

public extension FoldersRepository {
    func refreshFolders(
        project: String,
        environment: String,
        path: SecretPath = .root,
        recursive: Bool = false
    ) async throws -> [Folder] {
        try await listFolders(
            project: project,
            environment: environment,
            path: path,
            recursive: recursive
        )
    }

    func listFolders(
        project: String,
        environment: String,
        path: SecretPath = .root,
        recursive: Bool = false
    ) async throws -> [Folder] {
        try await listFolders(
            project: project,
            environment: environment,
            path: path,
            recursive: recursive
        )
    }

    func deleteFolder(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool = false
    ) async throws {
        try await deleteFolder(
            project: project,
            environment: environment,
            path: path,
            recursive: recursive
        )
    }
}

/// Repository protocol for managing projects and environments.
public protocol ProjectsRepository: Sendable {
    func listProjects() async throws -> [Project]
    func getProject(slug: String) async throws -> Project
    func createProject(_ input: CreateProjectInput) async throws -> Project
    func updateProject(slug: String, input: UpdateProjectInput) async throws -> Project
    func deleteProject(slug: String) async throws
    func createEnvironment(project: String, input: CreateEnvironmentInput) async throws -> ProjectEnvironment
    func deleteEnvironment(project: String, environment: String) async throws
}

/// Repository protocol for managing machine and operator identities and their credentials.
public protocol IdentitiesRepository: Sendable {
    func listIdentities() async throws -> [Identity]
    func getIdentity(id: String) async throws -> Identity
    func createIdentity(_ input: CreateIdentityInput) async throws -> Identity
    func updateIdentity(id: String, input: UpdateIdentityInput) async throws -> Identity
    func deleteIdentity(id: String) async throws
    func createClientSecret(identityID: String, input: CreateClientSecretInput) async throws -> MintedClientSecret
    func revokeClientSecret(identityID: String, secretID: String) async throws
    func revokeIdentityTokens(identityID: String) async throws
}

/// Repository protocol for querying structured audit log events.
public protocol AuditRepository: Sendable {
    func queryAudit(_ query: AuditQuery) async throws -> [AuditEvent]
}

public extension AuditRepository {
    func queryAudit() async throws -> [AuditEvent] {
        try await queryAudit(AuditQuery())
    }
}

/// Repository protocol for policy dry-run checks and OIDC claim simulation.
public protocol PolicyRepository: Sendable {
    func checkPolicy(_ request: PolicyCheckRequest) async throws -> PolicyCheckResult
    func simulateOIDC(_ request: OIDCSimulateRequest) async throws -> OIDCSimulateResult
}

/// Repository protocol for server liveness, readiness, and administrative status.
public protocol ServerStatusRepository: Sendable {
    func healthz() async throws -> ServerHealth
    func readyz() async throws -> ServerHealth
    func adminStatus() async throws -> AdminStatus
}

/// Repository protocol for exporting encrypted vault backups.
///
/// Rekey and restore operations are deliberately omitted so no code path can invoke them.
public protocol BackupRepository: Sendable {
    func exportBackup() async throws -> Data
}

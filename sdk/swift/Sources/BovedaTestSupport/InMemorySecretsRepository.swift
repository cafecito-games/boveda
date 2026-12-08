// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Thread-safe in-memory fake conforming to `SecretsRepository` with full versioning and optimistic concurrency.
public actor InMemorySecretsRepository: SecretsRepository {
    private struct SecretKey: Hashable, Sendable {
        let project: String
        let environment: String
        let path: SecretPath
        let name: String
    }

    private struct StoredSecret: Sendable {
        var metadata: SecretMetadata
        var versions: [SecretVersion]
    }

    private var store: [SecretKey: StoredSecret] = [:]
    private var nextError: BovedaError?
    private let actorID: String

    public init(initialRecords: [SecretRecord] = [], actorID: String = "test-actor") {
        self.actorID = actorID
        for record in initialRecords {
            let key = SecretKey(
                project: record.metadata.project,
                environment: record.metadata.environment,
                path: record.metadata.path,
                name: record.metadata.name
            )
            let version = SecretVersion(
                version: record.metadata.version,
                contentType: record.metadata.contentType,
                notes: record.metadata.notes,
                byteLength: record.metadata.byteLength,
                sha256: record.metadata.sha256,
                createdAt: record.metadata.createdAt,
                createdBy: record.metadata.createdBy,
                value: record.value,
                encoding: record.encoding ?? record.value?.preferredEncoding
            )
            store[key] = StoredSecret(metadata: record.metadata, versions: [version])
        }
    }

    /// Seeds a secret along with explicit version history.
    public func seed(metadata: SecretMetadata, versions: [SecretVersion]) {
        let key = SecretKey(
            project: metadata.project,
            environment: metadata.environment,
            path: metadata.path,
            name: metadata.name
        )
        store[key] = StoredSecret(metadata: metadata, versions: versions)
    }

    /// Configures a one-shot error to throw on the next repository call.
    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    private func consumeNextError() throws {
        if let error = nextError {
            nextError = nil
            throw error
        }
    }

    public func listSecrets(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool,
        includeValues: Bool
    ) async throws -> [SecretRecord] {
        try consumeNextError()
        let results = store.values.compactMap { stored -> SecretRecord? in
            let meta = stored.metadata
            guard meta.project == project, meta.environment == environment else {
                return nil
            }
            if recursive {
                if !path.isRoot {
                    let prefix = path.rawValue + "/"
                    guard meta.path == path || meta.path.rawValue.hasPrefix(prefix) else {
                        return nil
                    }
                }
            } else {
                guard meta.path == path else {
                    return nil
                }
            }
            let latest = stored.versions.last
            return SecretRecord(
                metadata: meta,
                value: includeValues ? latest?.value : nil,
                encoding: includeValues ? latest?.encoding : nil
            )
        }
        return results.sorted { lhs, rhs in
            if lhs.metadata.path != rhs.metadata.path {
                return lhs.metadata.path < rhs.metadata.path
            }
            return lhs.metadata.name < rhs.metadata.name
        }
    }

    public func getSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        version: Int?
    ) async throws -> SecretRecord {
        try consumeNextError()
        let key = SecretKey(project: project, environment: environment, path: path, name: name)
        guard let stored = store[key] else {
            throw BovedaError.notFound
        }
        let target: SecretVersion
        if let version {
            guard let found = stored.versions.first(where: { $0.version == version }) else {
                throw BovedaError.notFound
            }
            target = found
        } else {
            guard let latest = stored.versions.last else {
                throw BovedaError.notFound
            }
            target = latest
        }
        let meta = SecretMetadata(
            project: stored.metadata.project,
            environment: stored.metadata.environment,
            path: stored.metadata.path,
            name: stored.metadata.name,
            version: target.version,
            contentType: target.contentType,
            notes: target.notes,
            byteLength: target.byteLength,
            sha256: target.sha256,
            createdAt: stored.metadata.createdAt,
            updatedAt: target.createdAt,
            createdBy: stored.metadata.createdBy,
            updatedBy: target.createdBy
        )
        return SecretRecord(metadata: meta, value: target.value, encoding: target.encoding)
    }

    public func putSecret(
        project: String,
        environment: String,
        name: String,
        input: PutSecretInput
    ) async throws -> SecretMetadata {
        try consumeNextError()
        let key = SecretKey(project: project, environment: environment, path: input.path, name: name)
        let now = Date()
        let currentVersion = store[key]?.metadata.version ?? 0
        if let expectedVersion = input.expectedVersion, expectedVersion != currentVersion {
            throw BovedaError.conflict(currentVersion: currentVersion)
        }
        let nextVersion = currentVersion + 1
        let encoding = input.value.preferredEncoding
        let digest = Self.deterministicDigest(for: input.value)
        let createdAt = store[key]?.metadata.createdAt ?? now
        let createdBy = store[key]?.metadata.createdBy ?? actorID

        let newMetadata = SecretMetadata(
            project: project,
            environment: environment,
            path: input.path,
            name: name,
            version: nextVersion,
            contentType: input.contentType,
            notes: input.notes,
            byteLength: input.value.byteCount,
            sha256: digest,
            createdAt: createdAt,
            updatedAt: now,
            createdBy: createdBy,
            updatedBy: actorID
        )
        let versionEntry = SecretVersion(
            version: nextVersion,
            contentType: input.contentType,
            notes: input.notes,
            byteLength: input.value.byteCount,
            sha256: digest,
            createdAt: now,
            createdBy: actorID,
            value: input.value,
            encoding: encoding
        )

        var versions = store[key]?.versions ?? []
        versions.append(versionEntry)
        store[key] = StoredSecret(metadata: newMetadata, versions: versions)
        return newMetadata
    }

    public func deleteSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String
    ) async throws {
        try consumeNextError()
        let key = SecretKey(project: project, environment: environment, path: path, name: name)
        guard store.removeValue(forKey: key) != nil else {
            throw BovedaError.notFound
        }
    }
}

extension InMemorySecretsRepository {
    public func listSecretVersions(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        includeValues: Bool
    ) async throws -> SecretVersionList {
        try consumeNextError()
        let key = SecretKey(project: project, environment: environment, path: path, name: name)
        guard let stored = store[key] else {
            throw BovedaError.notFound
        }
        let projected = stored.versions.map { version in
            SecretVersion(
                version: version.version,
                contentType: version.contentType,
                notes: version.notes,
                byteLength: version.byteLength,
                sha256: version.sha256,
                createdAt: version.createdAt,
                createdBy: version.createdBy,
                value: includeValues ? version.value : nil,
                encoding: includeValues ? version.encoding : nil
            )
        }
        return SecretVersionList(
            project: project,
            environment: environment,
            path: path,
            name: name,
            currentVersion: stored.metadata.version,
            versions: projected
        )
    }

    public func rollbackSecret(
        project: String,
        environment: String,
        name: String,
        input: RollbackSecretInput
    ) async throws -> SecretMetadata {
        try consumeNextError()
        let key = SecretKey(project: project, environment: environment, path: input.path, name: name)
        guard var stored = store[key] else {
            throw BovedaError.notFound
        }
        guard let target = stored.versions.first(where: { $0.version == input.targetVersion }) else {
            throw BovedaError.notFound
        }
        let now = Date()
        let nextVersion = stored.metadata.version + 1
        let notes = input.notes ?? target.notes
        let updatedMeta = SecretMetadata(
            project: project,
            environment: environment,
            path: input.path,
            name: name,
            version: nextVersion,
            contentType: target.contentType,
            notes: notes,
            byteLength: target.byteLength,
            sha256: target.sha256,
            createdAt: stored.metadata.createdAt,
            updatedAt: now,
            createdBy: stored.metadata.createdBy,
            updatedBy: actorID
        )
        let rolledBackVersion = SecretVersion(
            version: nextVersion,
            contentType: target.contentType,
            notes: notes,
            byteLength: target.byteLength,
            sha256: target.sha256,
            createdAt: now,
            createdBy: actorID,
            value: target.value,
            encoding: target.encoding
        )
        stored.metadata = updatedMeta
        stored.versions.append(rolledBackVersion)
        store[key] = stored
        return updatedMeta
    }

    private static func deterministicDigest(for value: SecretValue) -> String {
        value.withBytes { bytes in
            var hash: UInt64 = 14_695_981_039_346_656_037
            for byte in bytes {
                hash ^= UInt64(byte)
                hash &*= 1_099_511_628_211
            }
            return String(format: "%016llx", hash)
        }
    }
}

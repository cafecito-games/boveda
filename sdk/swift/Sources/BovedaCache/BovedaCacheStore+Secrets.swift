// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import SwiftData

extension BovedaCacheStore {
    public func cachedSecrets(in scope: CacheScope) throws -> [SecretMetadata] {
        let targetID = scope.profileID
        let project = scope.project
        let environment = scope.environment
        let descriptor = FetchDescriptor<CachedSecretMetadata>(
            predicate: #Predicate {
                $0.profileID == targetID && $0.projectSlug == project && $0.environmentSlug == environment
            }
        )
        let rows = try modelContext.fetch(descriptor)
        return rows
            .filter { Self.matchesSecretPath($0.path, scope: scope.path, recursive: scope.recursive) }
            .map { $0.toDomain() }
            .sorted { lhs, rhs in
                if lhs.path != rhs.path {
                    return lhs.path < rhs.path
                }
                return lhs.name < rhs.name
            }
    }

    public func replaceSecrets(
        _ items: [SecretMetadata],
        in scope: CacheScope,
        syncedAt: Date
    ) throws {
        let targetID = scope.profileID
        let project = scope.project
        let environment = scope.environment
        let descriptor = FetchDescriptor<CachedSecretMetadata>(
            predicate: #Predicate {
                $0.profileID == targetID && $0.projectSlug == project && $0.environmentSlug == environment
            }
        )
        let existing = try modelContext.fetch(descriptor)
        for row in existing where Self.matchesSecretPath(row.path, scope: scope.path, recursive: scope.recursive) {
            modelContext.delete(row)
        }

        for metadata in items {
            let model = CachedSecretMetadata(
                profileID: scope.profileID,
                projectSlug: metadata.project,
                environmentSlug: metadata.environment,
                path: metadata.path.rawValue,
                name: metadata.name,
                version: metadata.version,
                contentType: metadata.contentType,
                notes: metadata.notes,
                byteLength: metadata.byteLength,
                sha256: metadata.sha256,
                createdAt: metadata.createdAt,
                updatedAt: metadata.updatedAt,
                createdBy: metadata.createdBy,
                updatedBy: metadata.updatedBy,
                syncedAt: syncedAt
            )
            modelContext.insert(model)
        }

        try markSecretScopeSynced(scope, at: syncedAt)
        try modelContext.save()
    }

    public func upsertSecretMetadata(
        _ metadata: SecretMetadata,
        profileID: UUID,
        syncedAt: Date
    ) throws {
        let targetID = profileID
        let project = metadata.project
        let environment = metadata.environment
        let pathString = metadata.path.rawValue
        let secretName = metadata.name

        let descriptor = FetchDescriptor<CachedSecretMetadata>(
            predicate: #Predicate {
                $0.profileID == targetID
                    && $0.projectSlug == project
                    && $0.environmentSlug == environment
                    && $0.path == pathString
                    && $0.name == secretName
            }
        )

        if let existing = try modelContext.fetch(descriptor).first {
            existing.version = metadata.version
            existing.contentType = metadata.contentType
            existing.notes = metadata.notes
            existing.byteLength = metadata.byteLength
            existing.sha256 = metadata.sha256
            existing.createdAt = metadata.createdAt
            existing.updatedAt = metadata.updatedAt
            existing.createdBy = metadata.createdBy
            existing.updatedBy = metadata.updatedBy
            existing.syncedAt = syncedAt
        } else {
            let model = CachedSecretMetadata(
                profileID: profileID,
                projectSlug: project,
                environmentSlug: environment,
                path: pathString,
                name: secretName,
                version: metadata.version,
                contentType: metadata.contentType,
                notes: metadata.notes,
                byteLength: metadata.byteLength,
                sha256: metadata.sha256,
                createdAt: metadata.createdAt,
                updatedAt: metadata.updatedAt,
                createdBy: metadata.createdBy,
                updatedBy: metadata.updatedBy,
                syncedAt: syncedAt
            )
            modelContext.insert(model)
        }

        try modelContext.save()
    }

    public func removeSecretMetadata(
        profileID: UUID,
        project: String,
        environment: String,
        path: SecretPath,
        name: String
    ) throws {
        let targetID = profileID
        let pathString = path.rawValue
        let descriptor = FetchDescriptor<CachedSecretMetadata>(
            predicate: #Predicate {
                $0.profileID == targetID
                    && $0.projectSlug == project
                    && $0.environmentSlug == environment
                    && $0.path == pathString
                    && $0.name == name
            }
        )
        for row in try modelContext.fetch(descriptor) {
            modelContext.delete(row)
        }
        try modelContext.save()
    }
}

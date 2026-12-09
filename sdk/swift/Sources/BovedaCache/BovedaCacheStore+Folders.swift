// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import SwiftData

extension BovedaCacheStore {
    public func cachedFolders(in scope: CacheScope) throws -> [Folder] {
        let targetID = scope.profileID
        let project = scope.project
        let environment = scope.environment
        let descriptor = FetchDescriptor<CachedFolder>(
            predicate: #Predicate {
                $0.profileID == targetID && $0.projectSlug == project && $0.environmentSlug == environment
            }
        )
        let rows = try modelContext.fetch(descriptor)
        return rows
            .filter { Self.matchesFolderPath(SecretPath($0.path), scope: scope.path, recursive: scope.recursive) }
            .map { $0.toDomain() }
            .sorted { $0.path < $1.path }
    }

    public func replaceFolders(
        _ folders: [Folder],
        in scope: CacheScope,
        syncedAt: Date
    ) throws {
        let targetID = scope.profileID
        let project = scope.project
        let environment = scope.environment
        let descriptor = FetchDescriptor<CachedFolder>(
            predicate: #Predicate {
                $0.profileID == targetID && $0.projectSlug == project && $0.environmentSlug == environment
            }
        )
        let existing = try modelContext.fetch(descriptor)
        for row in existing
            where Self.matchesFolderPath(SecretPath(row.path), scope: scope.path, recursive: scope.recursive) {
            modelContext.delete(row)
        }

        for folder in folders {
            let model = CachedFolder(
                profileID: scope.profileID,
                projectSlug: project,
                environmentSlug: environment,
                path: folder.path.rawValue,
                name: folder.path.lastComponent,
                secretCount: folder.secretCount,
                createdAt: syncedAt,
                syncedAt: syncedAt
            )
            modelContext.insert(model)
        }

        try markFolderScopeSynced(scope, at: syncedAt)
        try modelContext.save()
    }

    public func upsertFolder(
        _ folder: Folder,
        in scope: CacheScope,
        syncedAt: Date
    ) throws {
        var current: SecretPath? = folder.path
        while let currentPath = current {
            let count = currentPath == folder.path ? folder.secretCount : 0
            let singleScope = CacheScope(
                profileID: scope.profileID,
                project: scope.project,
                environment: scope.environment,
                path: currentPath
            )
            try upsertSingleFolder(
                in: singleScope,
                secretCount: count,
                preserveExistingCount: currentPath != folder.path,
                syncedAt: syncedAt
            )
            current = currentPath.parent
        }
        try modelContext.save()
    }

    public func removeFolder(in scope: CacheScope) throws {
        let targetID = scope.profileID
        let project = scope.project
        let environment = scope.environment
        let folderDescriptor = FetchDescriptor<CachedFolder>(
            predicate: #Predicate {
                $0.profileID == targetID && $0.projectSlug == project && $0.environmentSlug == environment
            }
        )
        let prefix = scope.path.isRoot ? "/" : scope.path.rawValue + "/"
        for row in try modelContext.fetch(folderDescriptor) {
            let isTarget = row.path == scope.path.rawValue
            let isDescendant = scope.recursive && row.path.hasPrefix(prefix)
            if isTarget || isDescendant {
                modelContext.delete(row)
            }
        }

        if scope.recursive {
            let secretDescriptor = FetchDescriptor<CachedSecretMetadata>(
                predicate: #Predicate {
                    $0.profileID == targetID && $0.projectSlug == project && $0.environmentSlug == environment
                }
            )
            for row in try modelContext.fetch(secretDescriptor)
                where Self.matchesSecretPath(row.path, scope: scope.path, recursive: true) {
                modelContext.delete(row)
            }
        }

        try modelContext.save()
    }

    private func upsertSingleFolder(
        in scope: CacheScope,
        secretCount: Int,
        preserveExistingCount: Bool,
        syncedAt: Date
    ) throws {
        let targetID = scope.profileID
        let project = scope.project
        let environment = scope.environment
        let rawPath = scope.path.rawValue
        let descriptor = FetchDescriptor<CachedFolder>(
            predicate: #Predicate {
                $0.profileID == targetID
                    && $0.projectSlug == project
                    && $0.environmentSlug == environment
                    && $0.path == rawPath
            }
        )
        if let existing = try modelContext.fetch(descriptor).first {
            if !preserveExistingCount {
                existing.secretCount = secretCount
            }
            existing.syncedAt = syncedAt
        } else {
            let model = CachedFolder(
                profileID: scope.profileID,
                projectSlug: project,
                environmentSlug: environment,
                path: rawPath,
                name: scope.path.lastComponent,
                secretCount: secretCount,
                createdAt: syncedAt,
                syncedAt: syncedAt
            )
            modelContext.insert(model)
        }
    }
}

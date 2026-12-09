// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import SwiftData

extension BovedaCacheStore {
    private static let folderContentKind = "folders"
    private static let metadataContentKind = "metadata"

    /// Returns `nil` for an unsynchronized empty scope and preserves non-empty legacy cache hits.
    public func cachedSecretSnapshot(in scope: CacheScope) throws -> [SecretMetadata]? {
        let cached = try cachedSecrets(in: scope)
        return try hasScopeState(scope, contentKind: Self.metadataContentKind) || !cached.isEmpty
            ? cached
            : nil
    }

    /// Returns `nil` for an unsynchronized empty scope and preserves non-empty legacy cache hits.
    public func cachedFolderSnapshot(in scope: CacheScope) throws -> [Folder]? {
        let cached = try cachedFolders(in: scope)
        return try hasScopeState(scope, contentKind: Self.folderContentKind) || !cached.isEmpty
            ? cached
            : nil
    }

    internal func markSecretScopeSynced(_ scope: CacheScope, at date: Date) throws {
        try markScopeSynced(scope, contentKind: Self.metadataContentKind, at: date)
    }

    internal func markFolderScopeSynced(_ scope: CacheScope, at date: Date) throws {
        try markScopeSynced(scope, contentKind: Self.folderContentKind, at: date)
    }

    private func hasScopeState(_ scope: CacheScope, contentKind: String) throws -> Bool {
        let targetID = scope.profileID
        let project = scope.project
        let environment = scope.environment
        let path = scope.path.rawValue
        let recursive = scope.recursive
        let kind = contentKind
        let descriptor = FetchDescriptor<CachedScopeState>(
            predicate: #Predicate {
                $0.profileID == targetID
                    && $0.projectSlug == project
                    && $0.environmentSlug == environment
                    && $0.path == path
                    && $0.recursive == recursive
                    && $0.contentKind == kind
            }
        )
        return try modelContext.fetchCount(descriptor) > 0
    }

    private func markScopeSynced(_ scope: CacheScope, contentKind: String, at date: Date) throws {
        let targetID = scope.profileID
        let project = scope.project
        let environment = scope.environment
        let path = scope.path.rawValue
        let recursive = scope.recursive
        let kind = contentKind
        let descriptor = FetchDescriptor<CachedScopeState>(
            predicate: #Predicate {
                $0.profileID == targetID
                    && $0.projectSlug == project
                    && $0.environmentSlug == environment
                    && $0.path == path
                    && $0.recursive == recursive
                    && $0.contentKind == kind
            }
        )
        let existing = try modelContext.fetch(descriptor)
        if let first = existing.first {
            first.syncedAt = date
            for duplicate in existing.dropFirst() {
                modelContext.delete(duplicate)
            }
        } else {
            modelContext.insert(
                CachedScopeState(
                    profileID: scope.profileID,
                    projectSlug: scope.project,
                    environmentSlug: scope.environment,
                    path: scope.path.rawValue,
                    recursive: scope.recursive,
                    contentKind: contentKind,
                    syncedAt: date
                )
            )
        }
    }
}

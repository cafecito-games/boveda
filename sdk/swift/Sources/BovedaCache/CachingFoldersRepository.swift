// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Caching decorator over `FoldersRepository` providing cache-first folder listing, background
/// revalidation, offline read fallback, and online-only mutations.
public final class CachingFoldersRepository: FoldersRepository, Sendable {
    private let remote: any FoldersRepository
    private let cache: BovedaCacheStore
    private let profileIDProvider: @Sendable () async -> UUID
    private let isOnline: @Sendable () async -> Bool
    private let onRevalidated: (@Sendable ([Folder]) async -> Void)?
    private let clock: @Sendable () -> Date
    private let revalidationTracker = RevalidationTracker()

    public init(
        remote: any FoldersRepository,
        cache: BovedaCacheStore,
        profileID: UUID,
        isOnline: @escaping @Sendable () async -> Bool = { true },
        onRevalidated: (@Sendable ([Folder]) async -> Void)? = nil,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.remote = remote
        self.cache = cache
        self.profileIDProvider = { profileID }
        self.isOnline = isOnline
        self.onRevalidated = onRevalidated
        self.clock = clock
    }

    public init(
        remote: any FoldersRepository,
        cache: BovedaCacheStore,
        profileIDProvider: @escaping @Sendable () async -> UUID,
        isOnline: @escaping @Sendable () async -> Bool = { true },
        onRevalidated: (@Sendable ([Folder]) async -> Void)? = nil,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.remote = remote
        self.cache = cache
        self.profileIDProvider = profileIDProvider
        self.isOnline = isOnline
        self.onRevalidated = onRevalidated
        self.clock = clock
    }

    public func listFolders(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws -> [Folder] {
        let scope = CacheScope(
            profileID: await profileIDProvider(),
            project: project,
            environment: environment,
            path: path,
            recursive: recursive
        )
        if let cached = try await cache.cachedFolderSnapshot(in: scope) {
            await scheduleRevalidation(in: scope)
            return cached
        }

        guard await isOnline() else {
            throw BovedaError.networkUnavailable
        }
        return try await fetchAndCacheFolders(in: scope)
    }

    /// Forces an inline remote refresh of cached folders for the given scope.
    public func refreshFolders(
        project: String,
        environment: String,
        path: SecretPath = .root,
        recursive: Bool = false
    ) async throws -> [Folder] {
        guard await isOnline() else {
            throw BovedaError.networkUnavailable
        }
        let scope = CacheScope(
            profileID: await profileIDProvider(),
            project: project,
            environment: environment,
            path: path,
            recursive: recursive
        )
        return try await fetchAndCacheFolders(in: scope)
    }

    /// Compatibility alias for callers that used the concrete cache API.
    public func revalidateFolders(
        project: String,
        environment: String,
        path: SecretPath = .root,
        recursive: Bool = false
    ) async throws -> [Folder] {
        try await refreshFolders(
            project: project,
            environment: environment,
            path: path,
            recursive: recursive
        )
    }

    /// Awaits completion of any in-flight background revalidation tasks.
    public func waitForPendingRevalidations() async {
        await revalidationTracker.waitForAll()
    }

    public func createFolder(
        project: String,
        environment: String,
        path: SecretPath
    ) async throws -> Folder {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        let folder: Folder
        do {
            folder = try await remote.createFolder(
                project: project,
                environment: environment,
                path: path
            )
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }

        let scope = CacheScope(
            profileID: await profileIDProvider(),
            project: project,
            environment: environment,
            path: path
        )
        try? await cache.upsertFolder(folder, in: scope, syncedAt: clock())
        return folder
    }

    public func deleteFolder(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        do {
            try await remote.deleteFolder(
                project: project,
                environment: environment,
                path: path,
                recursive: recursive
            )
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }

        let scope = CacheScope(
            profileID: await profileIDProvider(),
            project: project,
            environment: environment,
            path: path,
            recursive: recursive
        )
        try? await cache.removeFolder(in: scope)
    }

    private func fetchAndCacheFolders(in scope: CacheScope) async throws -> [Folder] {
        let folders = try await remote.listFolders(
            project: scope.project,
            environment: scope.environment,
            path: scope.path,
            recursive: scope.recursive
        )
        try await cache.replaceFolders(folders, in: scope, syncedAt: clock())
        return folders
    }

    private func scheduleRevalidation(in scope: CacheScope) async {
        await revalidationTracker.schedule { [self] in
            guard await isOnline() else {
                return
            }
            guard let updated = try? await fetchAndCacheFolders(in: scope) else {
                return
            }
            await onRevalidated?(updated)
        }
    }
}

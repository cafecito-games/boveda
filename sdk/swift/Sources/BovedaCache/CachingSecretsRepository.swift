// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Caching decorator over `SecretsRepository` that serves cached metadata immediately, revalidates
/// against the remote repository in the background, passes secret values straight through without
/// ever persisting them, and refuses all writes while offline.
public final class CachingSecretsRepository: SecretsRepository, Sendable {
    private let remote: any SecretsRepository
    private let cache: BovedaCacheStore
    private let profileIDProvider: @Sendable () async -> UUID
    private let isOnline: @Sendable () async -> Bool
    private let onRevalidated: (@Sendable ([SecretRecord]) async -> Void)?
    private let clock: @Sendable () -> Date
    private let revalidationTracker = RevalidationTracker()

    public init(
        remote: any SecretsRepository,
        cache: BovedaCacheStore,
        profileID: UUID,
        isOnline: @escaping @Sendable () async -> Bool = { true },
        onRevalidated: (@Sendable ([SecretRecord]) async -> Void)? = nil,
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
        remote: any SecretsRepository,
        cache: BovedaCacheStore,
        profileIDProvider: @escaping @Sendable () async -> UUID,
        isOnline: @escaping @Sendable () async -> Bool = { true },
        onRevalidated: (@Sendable ([SecretRecord]) async -> Void)? = nil,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.remote = remote
        self.cache = cache
        self.profileIDProvider = profileIDProvider
        self.isOnline = isOnline
        self.onRevalidated = onRevalidated
        self.clock = clock
    }

    public func listSecrets(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool,
        includeValues: Bool
    ) async throws -> [SecretRecord] {
        let profileID = await profileIDProvider()
        let scope = CacheScope(
            profileID: profileID,
            project: project,
            environment: environment,
            path: path,
            recursive: recursive
        )

        if includeValues {
            return try await fetchSecretsWithValues(in: scope)
        }

        if let cached = try await cache.cachedSecretSnapshot(in: scope) {
            await scheduleRevalidation(in: scope)
            return cached.map { SecretRecord(metadata: $0, value: nil, encoding: nil) }
        }

        guard await isOnline() else {
            throw BovedaError.networkUnavailable
        }
        return try await fetchAndCacheMetadata(in: scope)
    }

    /// Forces an inline remote refresh of secret metadata for the given scope and updates the cache.
    public func refreshSecrets(
        project: String,
        environment: String,
        path: SecretPath = .root,
        recursive: Bool = false,
        includeValues: Bool = false
    ) async throws -> [SecretRecord] {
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
        if includeValues {
            return try await fetchSecretsWithValues(in: scope)
        }
        return try await fetchAndCacheMetadata(in: scope)
    }

    /// Compatibility alias for callers that used the concrete cache API.
    public func revalidateSecrets(
        project: String,
        environment: String,
        path: SecretPath = .root,
        recursive: Bool = false
    ) async throws -> [SecretRecord] {
        try await refreshSecrets(
            project: project,
            environment: environment,
            path: path,
            recursive: recursive,
            includeValues: false
        )
    }

    /// Awaits completion of any in-flight background revalidation tasks.
    public func waitForPendingRevalidations() async {
        await revalidationTracker.waitForAll()
    }

    public func getSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        version: Int?
    ) async throws -> SecretRecord {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        // Values pass straight through without touching SwiftData.
        return try await remote.getSecret(
            project: project,
            environment: environment,
            path: path,
            name: name,
            version: version
        )
    }

    public func listSecretVersions(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        includeValues: Bool
    ) async throws -> SecretVersionList {
        guard await isOnline() else {
            throw BovedaError.networkUnavailable
        }
        return try await remote.listSecretVersions(
            project: project,
            environment: environment,
            path: path,
            name: name,
            includeValues: includeValues
        )
    }
}

extension CachingSecretsRepository {
    public func putSecret(
        project: String,
        environment: String,
        name: String,
        input: PutSecretInput
    ) async throws -> SecretMetadata {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        let metadata: SecretMetadata
        do {
            metadata = try await remote.putSecret(
                project: project,
                environment: environment,
                name: name,
                input: input
            )
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }

        let profileID = await profileIDProvider()
        try? await cache.upsertSecretMetadata(metadata, profileID: profileID, syncedAt: clock())
        return metadata
    }

    public func deleteSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String
    ) async throws {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        do {
            try await remote.deleteSecret(
                project: project,
                environment: environment,
                path: path,
                name: name
            )
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }

        let profileID = await profileIDProvider()
        try? await cache.removeSecretMetadata(
            profileID: profileID,
            project: project,
            environment: environment,
            path: path,
            name: name
        )
    }

    public func rollbackSecret(
        project: String,
        environment: String,
        name: String,
        input: RollbackSecretInput
    ) async throws -> SecretMetadata {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        let metadata: SecretMetadata
        do {
            metadata = try await remote.rollbackSecret(
                project: project,
                environment: environment,
                name: name,
                input: input
            )
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }

        let profileID = await profileIDProvider()
        try? await cache.upsertSecretMetadata(metadata, profileID: profileID, syncedAt: clock())
        return metadata
    }

    private func fetchSecretsWithValues(in scope: CacheScope) async throws -> [SecretRecord] {
        guard await isOnline() else {
            throw BovedaError.networkUnavailable
        }
        let records = try await remote.listSecrets(
            project: scope.project,
            environment: scope.environment,
            path: scope.path,
            recursive: scope.recursive,
            includeValues: true
        )
        // Persist metadata projection only — never secret values or encodings.
        try? await cache.replaceSecrets(records.map(\.metadata), in: scope, syncedAt: clock())
        return records
    }

    private func fetchAndCacheMetadata(in scope: CacheScope) async throws -> [SecretRecord] {
        let remoteRecords = try await remote.listSecrets(
            project: scope.project,
            environment: scope.environment,
            path: scope.path,
            recursive: scope.recursive,
            includeValues: false
        )
        let metadataList = remoteRecords.map(\.metadata)
        try await cache.replaceSecrets(metadataList, in: scope, syncedAt: clock())
        return metadataList.map { SecretRecord(metadata: $0, value: nil, encoding: nil) }
    }

    private func scheduleRevalidation(in scope: CacheScope) async {
        await revalidationTracker.schedule { [self] in
            guard await isOnline() else {
                return
            }
            guard let updated = try? await fetchAndCacheMetadata(in: scope) else {
                return
            }
            await onRevalidated?(updated)
        }
    }
}

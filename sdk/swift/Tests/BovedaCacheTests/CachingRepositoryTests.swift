// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCache
import BovedaCore
import BovedaTestSupport
import Foundation
import Testing

private actor OnlineFlag {
    var value: Bool

    init(_ initial: Bool = true) {
        self.value = initial
    }

    func set(_ newValue: Bool) {
        self.value = newValue
    }
}

private actor RevalidationRecorder<Item: Sendable> {
    private(set) var batches: [[Item]] = []

    func record(_ items: [Item]) {
        batches.append(items)
    }
}

private actor GatedSecretsRepository: SecretsRepository {
    private let inner: InMemorySecretsRepository
    private var listGate: CheckedContinuation<Void, Never>?
    private var shouldBlockList = false
    private(set) var listCallCount = 0

    init(inner: InMemorySecretsRepository) {
        self.inner = inner
    }

    func blockNextList() {
        shouldBlockList = true
    }

    func releaseList() {
        shouldBlockList = false
        listGate?.resume()
        listGate = nil
    }

    func listSecrets(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool,
        includeValues: Bool
    ) async throws -> [SecretRecord] {
        listCallCount += 1
        if shouldBlockList {
            await withCheckedContinuation { continuation in
                listGate = continuation
            }
        }
        return try await inner.listSecrets(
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
        path: SecretPath,
        name: String,
        version: Int?
    ) async throws -> SecretRecord {
        try await inner.getSecret(
            project: project,
            environment: environment,
            path: path,
            name: name,
            version: version
        )
    }

    func putSecret(
        project: String,
        environment: String,
        name: String,
        input: PutSecretInput
    ) async throws -> SecretMetadata {
        try await inner.putSecret(project: project, environment: environment, name: name, input: input)
    }

    func deleteSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String
    ) async throws {
        try await inner.deleteSecret(project: project, environment: environment, path: path, name: name)
    }

    func listSecretVersions(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        includeValues: Bool
    ) async throws -> SecretVersionList {
        try await inner.listSecretVersions(
            project: project,
            environment: environment,
            path: path,
            name: name,
            includeValues: includeValues
        )
    }

    func rollbackSecret(
        project: String,
        environment: String,
        name: String,
        input: RollbackSecretInput
    ) async throws -> SecretMetadata {
        try await inner.rollbackSecret(project: project, environment: environment, name: name, input: input)
    }
}

@Suite("CachingSecretsRepositoryTests")
struct CachingSecretsRepositoryTests {
    private static func makeSampleSecretRecord(
        name: String = "API_KEY",
        version: Int = 1,
        plaintext: String = "super-sensitive-plaintext-value"
    ) -> SecretRecord {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let metadata = SecretMetadata(
            project: "app",
            environment: "prod",
            path: .root,
            name: name,
            version: version,
            contentType: "text/plain",
            notes: "v\(version)",
            byteLength: plaintext.utf8.count,
            sha256: "sha256-v\(version)",
            createdAt: now,
            updatedAt: now,
            createdBy: "id_1",
            updatedBy: "id_1"
        )
        return SecretRecord(metadata: metadata, value: SecretValue(utf8: plaintext), encoding: .utf8)
    }

    @Test("A synchronized empty secret scope remains a cache hit while offline")
    func emptySecretScopeRemainsCacheHit() async throws {
        let profileID = UUID()
        let cache = try BovedaCacheStore.inMemory()
        let remote = GatedSecretsRepository(inner: InMemorySecretsRepository())
        let onlineFlag = OnlineFlag(true)
        let repository = CachingSecretsRepository(
            remote: remote,
            cache: cache,
            profileID: profileID,
            isOnline: { await onlineFlag.value }
        )

        let initial = try await repository.listSecrets(project: "app", environment: "prod")
        #expect(initial.isEmpty)
        #expect(await remote.listCallCount == 1)

        await onlineFlag.set(false)
        let cached = try await repository.listSecrets(project: "app", environment: "prod")
        #expect(cached.isEmpty)
        #expect(await remote.listCallCount == 1)
    }

    @Test("Legacy non-empty secret rows remain cache hits without scope state")
    func legacySecretRowsRemainCacheHits() async throws {
        let profileID = UUID()
        let cache = try BovedaCacheStore.inMemory()
        let record = Self.makeSampleSecretRecord()
        try await cache.upsertSecretMetadata(
            record.metadata,
            profileID: profileID,
            syncedAt: record.metadata.updatedAt
        )
        let remote = GatedSecretsRepository(inner: InMemorySecretsRepository())
        let repository = CachingSecretsRepository(
            remote: remote,
            cache: cache,
            profileID: profileID,
            isOnline: { false }
        )

        let cached = try await repository.listSecrets(project: "app", environment: "prod")

        #expect(cached.map(\.metadata.name) == ["API_KEY"])
        #expect(await remote.listCallCount == 0)
    }

    @Test("Protocol refresh bypasses an empty cached secret scope")
    func protocolRefreshBypassesEmptySecretCache() async throws {
        let remote = GatedSecretsRepository(inner: InMemorySecretsRepository())
        let concrete = CachingSecretsRepository(
            remote: remote,
            cache: try BovedaCacheStore.inMemory(),
            profileID: UUID()
        )
        let repository: any SecretsRepository = concrete

        _ = try await repository.listSecrets(project: "app", environment: "prod")
        _ = try await repository.refreshSecrets(
            project: "app",
            environment: "prod",
            path: .root,
            recursive: false,
            includeValues: false
        )

        #expect(await remote.listCallCount == 2)
    }

    @Test("CachingSecretsRepository returns cached metadata immediately and updates via background revalidation")
    func secretsCacheFirstAndRevalidation() async throws {
        let profileID = UUID()
        let cache = try BovedaCacheStore.inMemory()
        let inner = InMemorySecretsRepository(initialRecords: [Self.makeSampleSecretRecord(version: 1)])
        let gatedRemote = GatedSecretsRepository(inner: inner)
        let recorder = RevalidationRecorder<SecretRecord>()

        let repo = CachingSecretsRepository(
            remote: gatedRemote,
            cache: cache,
            profileID: profileID,
            onRevalidated: { await recorder.record($0) }
        )

        let initial = try await repo.listSecrets(project: "app", environment: "prod")
        #expect(initial.count == 1)
        #expect(initial.first?.metadata.version == 1)
        #expect(initial.first?.value == nil)

        _ = try await inner.putSecret(
            project: "app",
            environment: "prod",
            name: "API_KEY",
            input: PutSecretInput(value: SecretValue(utf8: "updated-secret-v2"), notes: "v2")
        )
        await gatedRemote.blockNextList()

        // Returns cached version 1 immediately while remote is blocked.
        let cachedRead = try await repo.listSecrets(project: "app", environment: "prod")
        #expect(cachedRead.first?.metadata.version == 1)
        #expect(cachedRead.first?.value == nil)

        await gatedRemote.releaseList()
        await repo.waitForPendingRevalidations()

        let revalidatedBatches = await recorder.batches
        #expect(revalidatedBatches.count == 1)
        #expect(revalidatedBatches.first?.first?.metadata.version == 2)
        #expect(revalidatedBatches.first?.first?.value == nil)

        let refreshed = try await repo.listSecrets(project: "app", environment: "prod")
        #expect(refreshed.first?.metadata.version == 2)
        #expect(refreshed.first?.value == nil)
    }

    @Test("getSecret passes values straight through without storing them anywhere in SwiftData")
    func getSecretPassesValueWithoutPersisting() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("boveda-cache-value-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let plaintext = "UNIQUE-PLAINTEXT-MUST-NEVER-TOUCH-DISK-987654321"
        let profileID = UUID()
        let cache = try BovedaCacheStore.persistent(directoryURL: tempDir)
        let remote = InMemorySecretsRepository(
            initialRecords: [Self.makeSampleSecretRecord(plaintext: plaintext)]
        )
        let repo = CachingSecretsRepository(remote: remote, cache: cache, profileID: profileID)

        _ = try await repo.listSecrets(project: "app", environment: "prod")
        let fetched = try await repo.getSecret(project: "app", environment: "prod", name: "API_KEY")
        #expect(fetched.value == SecretValue(utf8: plaintext))

        let fileURLs = try FileManager.default.contentsOfDirectory(
            at: tempDir,
            includingPropertiesForKeys: nil
        )
        #expect(!fileURLs.isEmpty)
        let needle = Data(plaintext.utf8)
        for fileURL in fileURLs {
            let fileData = try Data(contentsOf: fileURL)
            #expect(fileData.range(of: needle) == nil, "Secret plaintext leaked into \(fileURL.lastPathComponent)!")
        }
    }

    @Test("Offline serves cached metadata and refuses putSecret, deleteSecret, and rollbackSecret")
    func offlineReadAllowedAndWritesRefused() async throws {
        let profileID = UUID()
        let cache = try BovedaCacheStore.inMemory()
        let remote = InMemorySecretsRepository(initialRecords: [Self.makeSampleSecretRecord(version: 1)])
        let onlineFlag = OnlineFlag(true)

        let repo = CachingSecretsRepository(
            remote: remote,
            cache: cache,
            profileID: profileID,
            isOnline: { await onlineFlag.value }
        )

        _ = try await repo.listSecrets(project: "app", environment: "prod")
        await onlineFlag.set(false)
        await remote.setNextError(.networkUnavailable)

        let offlineList = try await repo.listSecrets(project: "app", environment: "prod")
        await repo.waitForPendingRevalidations()
        #expect(offlineList.count == 1)
        #expect(offlineList.first?.metadata.name == "API_KEY")
        #expect(offlineList.first?.value == nil)

        await #expect(throws: BovedaError.offlineReadOnly) {
            _ = try await repo.getSecret(project: "app", environment: "prod", name: "API_KEY")
        }
        await #expect(throws: BovedaError.offlineReadOnly) {
            _ = try await repo.putSecret(
                project: "app",
                environment: "prod",
                name: "OFFLINE_SECRET",
                input: PutSecretInput(value: SecretValue(utf8: "never-queued-plaintext"))
            )
        }
        await #expect(throws: BovedaError.offlineReadOnly) {
            try await repo.deleteSecret(project: "app", environment: "prod", name: "API_KEY")
        }
        await #expect(throws: BovedaError.offlineReadOnly) {
            _ = try await repo.rollbackSecret(
                project: "app",
                environment: "prod",
                name: "API_KEY",
                input: RollbackSecretInput(targetVersion: 1)
            )
        }

        #expect(try await cache.secretCount(profileID: profileID) == 1)
        await remote.setNextError(nil)
        let remoteSecrets = try await remote.listSecrets(project: "app", environment: "prod")
        #expect(remoteSecrets.map(\.metadata.name) == ["API_KEY"])
    }

    @Test("Online writes update and remove cached metadata only")
    func onlineWritesSyncCacheMetadata() async throws {
        let profileID = UUID()
        let cache = try BovedaCacheStore.inMemory()
        let remote = InMemorySecretsRepository()
        let repo = CachingSecretsRepository(remote: remote, cache: cache, profileID: profileID)

        let v1 = try await repo.putSecret(
            project: "app",
            environment: "prod",
            name: "STRIPE_KEY",
            input: PutSecretInput(value: SecretValue(utf8: "sk_live_v1"))
        )
        #expect(v1.version == 1)

        let v2 = try await repo.putSecret(
            project: "app",
            environment: "prod",
            name: "STRIPE_KEY",
            input: PutSecretInput(value: SecretValue(utf8: "sk_live_v2"), expectedVersion: 1)
        )
        #expect(v2.version == 2)

        let rolledBack = try await repo.rollbackSecret(
            project: "app",
            environment: "prod",
            name: "STRIPE_KEY",
            input: RollbackSecretInput(targetVersion: 1)
        )
        #expect(rolledBack.version == 3)

        let scope = CacheScope(profileID: profileID, project: "app", environment: "prod")
        let cachedAfterRollback = try await cache.cachedSecrets(in: scope)
        #expect(cachedAfterRollback.count == 1)
        #expect(cachedAfterRollback.first?.version == 3)

        try await repo.deleteSecret(project: "app", environment: "prod", name: "STRIPE_KEY")
        #expect(try await cache.secretCount(profileID: profileID) == 0)
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCache
import BovedaCore
import Foundation
import Testing

@Suite("CachePurgeAndStorageSecurityTests")
struct CachePurgeAndStorageSecurityTests {
    private static func seedAllEntities(in cache: BovedaCacheStore, profileID: UUID) async throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let scope = CacheScope(
            profileID: profileID,
            project: "web",
            environment: "prod",
            path: .root,
            recursive: true
        )
        let project = Project(
            slug: "web",
            displayName: "Web",
            description: "Primary web app",
            environments: [
                ProjectEnvironment(slug: "dev", folders: [.root], createdAt: now),
                ProjectEnvironment(slug: "prod", folders: [.root, "/db"], createdAt: now),
            ],
            createdAt: now,
            updatedAt: now
        )
        try await cache.replaceProjects([project], profileID: profileID, syncedAt: now)
        try await cache.replaceFolders(
            [Folder(path: .root, secretCount: 1), Folder(path: "/db", secretCount: 1)],
            in: scope,
            syncedAt: now
        )
        let metadata = SecretMetadata(
            project: "web",
            environment: "prod",
            path: "/db",
            name: "DATABASE_URL",
            version: 3,
            contentType: "text/plain",
            notes: "Main database",
            byteLength: 32,
            sha256: "deadbeef",
            createdAt: now,
            updatedAt: now,
            createdBy: "id_1",
            updatedBy: "id_1"
        )
        try await cache.replaceSecrets([metadata], in: scope, syncedAt: now)
    }

    @Test("purgeAll completely empties projects, environments, folders, and secret metadata")
    func purgeAllEmptiesStore() async throws {
        let cache = try BovedaCacheStore.inMemory()
        let profileA = UUID()
        let profileB = UUID()

        try await Self.seedAllEntities(in: cache, profileID: profileA)
        try await Self.seedAllEntities(in: cache, profileID: profileB)

        #expect(try await cache.projectCount() == 2)
        #expect(try await cache.environmentCount() == 4)
        #expect(try await cache.folderCount() == 4)
        #expect(try await cache.secretCount() == 2)

        try await cache.purgeAll()

        #expect(try await cache.totalCachedRecordCount() == 0)
        #expect(try await cache.projectCount() == 0)
        #expect(try await cache.environmentCount() == 0)
        #expect(try await cache.folderCount() == 0)
        #expect(try await cache.secretCount() == 0)
    }

    @Test("purge(profileID:) empties all cached records for invalidated or removed profile")
    func purgeByProfileIDEmptiesTargetProfile() async throws {
        let cache = try BovedaCacheStore.inMemory()
        let invalidatedProfile = UUID()
        let survivingProfile = UUID()

        try await Self.seedAllEntities(in: cache, profileID: invalidatedProfile)
        try await Self.seedAllEntities(in: cache, profileID: survivingProfile)

        try await cache.purge(profileID: invalidatedProfile)

        #expect(try await cache.totalCachedRecordCount(profileID: invalidatedProfile) == 0)
        #expect(try await cache.projectCount(profileID: invalidatedProfile) == 0)
        #expect(try await cache.environmentCount(profileID: invalidatedProfile) == 0)
        #expect(try await cache.folderCount(profileID: invalidatedProfile) == 0)
        #expect(try await cache.secretCount(profileID: invalidatedProfile) == 0)

        #expect(try await cache.projectCount(profileID: survivingProfile) == 1)
        #expect(try await cache.environmentCount(profileID: survivingProfile) == 2)
        #expect(try await cache.folderCount(profileID: survivingProfile) == 2)
        #expect(try await cache.secretCount(profileID: survivingProfile) == 1)

        try await cache.purge(profileID: survivingProfile)
        #expect(try await cache.totalCachedRecordCount() == 0)
    }

    @Test("On-disk persistent cache store enforces isExcludedFromBackup and file protection")
    func persistentStoreSecurityAttributes() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("boveda-cache-security-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let cache = try BovedaCacheStore.persistent(directoryURL: tempDir)
        let profileID = UUID()
        try await Self.seedAllEntities(in: cache, profileID: profileID)

        let storeURL = try #require(cache.storeURL)
        #expect(FileManager.default.fileExists(atPath: storeURL.path))

        let dirValues = try tempDir.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(dirValues.isExcludedFromBackup == true)

        let fileValues = try storeURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(fileValues.isExcludedFromBackup == true)

        #if os(iOS)
        let dirAttributes = try FileManager.default.attributesOfItem(atPath: tempDir.path)
        #expect(dirAttributes[.protectionKey] as? FileProtectionType == .complete)

        let fileAttributes = try FileManager.default.attributesOfItem(atPath: storeURL.path)
        #expect(fileAttributes[.protectionKey] as? FileProtectionType == .complete)
        #endif
    }
}

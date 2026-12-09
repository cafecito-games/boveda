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
        #expect(try await cache.scopeStateCount() == 4)

        try await cache.purgeAll()

        #expect(try await cache.totalCachedRecordCount() == 0)
        #expect(try await cache.projectCount() == 0)
        #expect(try await cache.environmentCount() == 0)
        #expect(try await cache.folderCount() == 0)
        #expect(try await cache.secretCount() == 0)
        #expect(try await cache.scopeStateCount() == 0)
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
        #expect(try await cache.scopeStateCount(profileID: invalidatedProfile) == 0)

        #expect(try await cache.projectCount(profileID: survivingProfile) == 1)
        #expect(try await cache.environmentCount(profileID: survivingProfile) == 2)
        #expect(try await cache.folderCount(profileID: survivingProfile) == 2)
        #expect(try await cache.secretCount(profileID: survivingProfile) == 1)
        #expect(try await cache.scopeStateCount(profileID: survivingProfile) == 2)

        try await cache.purge(profileID: survivingProfile)
        #expect(try await cache.totalCachedRecordCount() == 0)
    }

    @Test("On-disk persistent cache store enforces isExcludedFromBackup and file protection")
    func persistentStoreSecurityAttributes() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("boveda-cache-security-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let fileManager = RecordingFileManager()
        let cache = try BovedaCacheStore.persistent(directoryURL: tempDir, fileManager: fileManager)
        let profileID = UUID()
        try await Self.seedAllEntities(in: cache, profileID: profileID)

        let storeURL = try #require(cache.storeURL)
        #expect(fileManager.fileExists(atPath: storeURL.path))

        let dirValues = try tempDir.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(dirValues.isExcludedFromBackup == true)

        let fileValues = try storeURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(fileValues.isExcludedFromBackup == true)

        #if os(iOS)
        #expect(fileManager.recordedProtection(forPath: tempDir.path) == .complete)
        #expect(fileManager.recordedProtection(forPath: storeURL.path) == .complete)

        #if !targetEnvironment(simulator)
        let dirAttributes = try fileManager.attributesOfItem(atPath: tempDir.path)
        #expect(dirAttributes[.protectionKey] as? FileProtectionType == .complete)

        let fileAttributes = try fileManager.attributesOfItem(atPath: storeURL.path)
        #expect(fileAttributes[.protectionKey] as? FileProtectionType == .complete)
        #endif
        #endif
    }
}

#if os(iOS)
private final class RecordingFileManager: FileManager, @unchecked Sendable {
    private let lock = NSLock()
    private var protectionByPath: [String: FileProtectionType] = [:]

    override func setAttributes(
        _ attributes: [FileAttributeKey: Any],
        ofItemAtPath path: String
    ) throws {
        if let protection = attributes[.protectionKey] as? FileProtectionType {
            let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
            lock.withLock {
                protectionByPath[standardized] = protection
            }
        }
        try super.setAttributes(attributes, ofItemAtPath: path)
    }

    func recordedProtection(forPath path: String) -> FileProtectionType? {
        let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
        return lock.withLock {
            protectionByPath[standardized]
        }
    }
}
#else
private final class RecordingFileManager: FileManager, @unchecked Sendable {}
#endif

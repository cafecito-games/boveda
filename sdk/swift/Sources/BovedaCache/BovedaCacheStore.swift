// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import SwiftData

/// Scoped lookup key for cached folder and secret metadata queries.
public struct CacheScope: Sendable, Equatable, Hashable {
    public let profileID: UUID
    public let project: String
    public let environment: String
    public let path: SecretPath
    public let recursive: Bool

    public init(
        profileID: UUID,
        project: String,
        environment: String,
        path: SecretPath = .root,
        recursive: Bool = false
    ) {
        self.profileID = profileID
        self.project = project
        self.environment = environment
        self.path = path
        self.recursive = recursive
    }
}

/// SwiftData metadata store managing cached projects, environments, folders, and value-free
/// secret metadata.
///
/// Production stores are placed under Application Support with `NSFileProtectionComplete` (on iOS),
/// `isExcludedFromBackup = true`, and `cloudKitDatabase: .none`.
@ModelActor
public actor BovedaCacheStore: CachePurging {
    /// Complete SwiftData schema for Boveda's value-free metadata cache.
    public static let schema = Schema([
        CachedProject.self,
        CachedEnvironment.self,
        CachedFolder.self,
        CachedSecretMetadata.self,
        CachedScopeState.self,
    ])

    /// Default filename for the on-disk SQLite metadata store.
    public static let defaultStoreFileName = "BovedaMetadataCache.sqlite"

    /// Default subdirectory name under Application Support.
    public static let defaultDirectoryName = "BovedaCache"

    /// On-disk store URL, or `nil` when backed by an in-memory container.
    public nonisolated var storeURL: URL? {
        guard
            let configuration = modelContainer.configurations.first,
            !configuration.isStoredInMemoryOnly
        else {
            return nil
        }
        return configuration.url
    }

    /// Creates an isolated in-memory cache store suitable for fast unit tests.
    public static func inMemory() throws -> BovedaCacheStore {
        let configuration = ModelConfiguration(
            "BovedaMetadataCacheInMemory-\(UUID().uuidString)",
            schema: schema,
            isStoredInMemoryOnly: true,
            allowsSave: true,
            cloudKitDatabase: .none
        )
        let container = try ModelContainer(for: schema, configurations: [configuration])
        return BovedaCacheStore(modelContainer: container)
    }

    /// Creates an on-disk cache store in Application Support (or a custom directory for tests),
    /// applying backup exclusion and `NSFileProtectionComplete` on iOS.
    public static func persistent(
        directoryURL: URL? = nil,
        storeFileName: String = BovedaCacheStore.defaultStoreFileName,
        fileManager: FileManager = .default
    ) throws -> BovedaCacheStore {
        let targetDirectory: URL
        if let directoryURL {
            targetDirectory = directoryURL
        } else {
            let appSupport = try fileManager.url(
                for: .applicationSupportDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            )
            targetDirectory = appSupport.appendingPathComponent(defaultDirectoryName, isDirectory: true)
        }

        try createProtectedDirectory(at: targetDirectory, fileManager: fileManager)

        let storeFileURL = targetDirectory.appendingPathComponent(storeFileName, isDirectory: false)
        let configuration = ModelConfiguration(
            "BovedaMetadataCache",
            schema: schema,
            url: storeFileURL,
            allowsSave: true,
            cloudKitDatabase: .none
        )
        let container = try ModelContainer(for: schema, configurations: [configuration])
        try applyStoreSecurityAttributes(
            directoryURL: targetDirectory,
            storeURL: storeFileURL,
            fileManager: fileManager
        )
        return BovedaCacheStore(modelContainer: container)
    }

    /// Applies `isExcludedFromBackup = true` and (on iOS) `FileProtectionType.complete` to the
    /// cache directory, store file, and any SQLite WAL/SHM sidecar files.
    public static func applyStoreSecurityAttributes(
        directoryURL: URL,
        storeURL: URL,
        fileManager: FileManager = .default
    ) throws {
        try applySecurityAttributes(to: directoryURL, fileManager: fileManager)

        let candidateURLs = [
            storeURL,
            URL(fileURLWithPath: storeURL.path + "-wal"),
            URL(fileURLWithPath: storeURL.path + "-shm"),
        ]
        for url in candidateURLs where fileManager.fileExists(atPath: url.path) {
            try applySecurityAttributes(to: url, fileManager: fileManager)
        }
    }

    private static func createProtectedDirectory(at directoryURL: URL, fileManager: FileManager) throws {
        #if os(iOS)
        let attributes: [FileAttributeKey: Any]? = [.protectionKey: FileProtectionType.complete]
        #else
        let attributes: [FileAttributeKey: Any]? = nil
        #endif
        try fileManager.createDirectory(
            at: directoryURL,
            withIntermediateDirectories: true,
            attributes: attributes
        )
        try applySecurityAttributes(to: directoryURL, fileManager: fileManager)
    }

    private static func applySecurityAttributes(to url: URL, fileManager: FileManager) throws {
        #if os(iOS)
        try fileManager.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: url.path
        )
        #endif

        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        var mutableURL = url
        try mutableURL.setResourceValues(resourceValues)
    }

    // MARK: - CachePurging

    public func purgeAll() async throws {
        for item in try modelContext.fetch(FetchDescriptor<CachedScopeState>()) {
            modelContext.delete(item)
        }
        for item in try modelContext.fetch(FetchDescriptor<CachedSecretMetadata>()) {
            modelContext.delete(item)
        }
        for item in try modelContext.fetch(FetchDescriptor<CachedFolder>()) {
            modelContext.delete(item)
        }
        for item in try modelContext.fetch(FetchDescriptor<CachedEnvironment>()) {
            modelContext.delete(item)
        }
        for item in try modelContext.fetch(FetchDescriptor<CachedProject>()) {
            modelContext.delete(item)
        }
        try modelContext.save()
    }

    public func purge(profileID: UUID) async throws {
        let targetID = profileID

        let scopeStateDescriptor = FetchDescriptor<CachedScopeState>(
            predicate: #Predicate { $0.profileID == targetID }
        )
        for item in try modelContext.fetch(scopeStateDescriptor) {
            modelContext.delete(item)
        }

        let secretDescriptor = FetchDescriptor<CachedSecretMetadata>(
            predicate: #Predicate { $0.profileID == targetID }
        )
        for item in try modelContext.fetch(secretDescriptor) {
            modelContext.delete(item)
        }

        let folderDescriptor = FetchDescriptor<CachedFolder>(
            predicate: #Predicate { $0.profileID == targetID }
        )
        for item in try modelContext.fetch(folderDescriptor) {
            modelContext.delete(item)
        }

        let environmentDescriptor = FetchDescriptor<CachedEnvironment>(
            predicate: #Predicate { $0.profileID == targetID }
        )
        for item in try modelContext.fetch(environmentDescriptor) {
            modelContext.delete(item)
        }

        let projectDescriptor = FetchDescriptor<CachedProject>(
            predicate: #Predicate { $0.profileID == targetID }
        )
        for item in try modelContext.fetch(projectDescriptor) {
            modelContext.delete(item)
        }

        try modelContext.save()
    }

    // MARK: - Counts

    public func totalCachedRecordCount(profileID: UUID? = nil) throws -> Int {
        try projectCount(profileID: profileID)
            + environmentCount(profileID: profileID)
            + folderCount(profileID: profileID)
            + secretCount(profileID: profileID)
            + scopeStateCount(profileID: profileID)
    }

    public func projectCount(profileID: UUID? = nil) throws -> Int {
        if let targetID = profileID {
            return try modelContext.fetchCount(
                FetchDescriptor<CachedProject>(predicate: #Predicate { $0.profileID == targetID })
            )
        }
        return try modelContext.fetchCount(FetchDescriptor<CachedProject>())
    }

    public func environmentCount(profileID: UUID? = nil) throws -> Int {
        if let targetID = profileID {
            return try modelContext.fetchCount(
                FetchDescriptor<CachedEnvironment>(predicate: #Predicate { $0.profileID == targetID })
            )
        }
        return try modelContext.fetchCount(FetchDescriptor<CachedEnvironment>())
    }

    public func folderCount(profileID: UUID? = nil) throws -> Int {
        if let targetID = profileID {
            return try modelContext.fetchCount(
                FetchDescriptor<CachedFolder>(predicate: #Predicate { $0.profileID == targetID })
            )
        }
        return try modelContext.fetchCount(FetchDescriptor<CachedFolder>())
    }

    public func secretCount(profileID: UUID? = nil) throws -> Int {
        if let targetID = profileID {
            return try modelContext.fetchCount(
                FetchDescriptor<CachedSecretMetadata>(predicate: #Predicate { $0.profileID == targetID })
            )
        }
        return try modelContext.fetchCount(FetchDescriptor<CachedSecretMetadata>())
    }

    public func scopeStateCount(profileID: UUID? = nil) throws -> Int {
        if let targetID = profileID {
            return try modelContext.fetchCount(
                FetchDescriptor<CachedScopeState>(predicate: #Predicate { $0.profileID == targetID })
            )
        }
        return try modelContext.fetchCount(FetchDescriptor<CachedScopeState>())
    }

    // MARK: - Path Matching Helpers

    internal static func matchesSecretPath(_ rawPath: String, scope: SecretPath, recursive: Bool) -> Bool {
        if recursive {
            if scope.isRoot {
                return true
            }
            return rawPath == scope.rawValue || rawPath.hasPrefix(scope.rawValue + "/")
        }
        return rawPath == scope.rawValue
    }

    internal static func matchesFolderPath(_ candidate: SecretPath, scope: SecretPath, recursive: Bool) -> Bool {
        if recursive {
            if scope.isRoot {
                return true
            }
            return candidate == scope || candidate.rawValue.hasPrefix(scope.rawValue + "/")
        }
        return candidate == scope || candidate.parent == scope
    }
}

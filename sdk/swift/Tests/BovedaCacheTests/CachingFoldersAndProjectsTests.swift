// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCache
import BovedaCore
import BovedaTestSupport
import Foundation
import Testing

private actor ConnectivityState {
    var isOnline = true

    func setOnline(_ online: Bool) {
        isOnline = online
    }
}

private actor CountingFoldersRepository: FoldersRepository {
    private let inner = InMemoryFoldersRepository()
    private(set) var listCallCount = 0

    func listFolders(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws -> [Folder] {
        listCallCount += 1
        return try await inner.listFolders(
            project: project,
            environment: environment,
            path: path,
            recursive: recursive
        )
    }

    func createFolder(project: String, environment: String, path: SecretPath) async throws -> Folder {
        try await inner.createFolder(project: project, environment: environment, path: path)
    }

    func deleteFolder(project: String, environment: String, path: SecretPath, recursive: Bool) async throws {
        try await inner.deleteFolder(project: project, environment: environment, path: path, recursive: recursive)
    }
}

@Suite("CachingFoldersAndProjectsTests")
struct CachingFoldersAndProjectsTests {
    @Test("A synchronized empty folder scope remains a cache hit while offline")
    func emptyFolderScopeRemainsCacheHit() async throws {
        let connectivity = ConnectivityState()
        let remote = CountingFoldersRepository()
        let repository = CachingFoldersRepository(
            remote: remote,
            cache: try BovedaCacheStore.inMemory(),
            profileID: UUID(),
            isOnline: { await connectivity.isOnline }
        )

        let path = SecretPath("/empty")
        let initial = try await repository.listFolders(
            project: "app",
            environment: "prod",
            path: path,
            recursive: false
        )
        #expect(initial.isEmpty)
        #expect(await remote.listCallCount == 1)

        await connectivity.setOnline(false)
        let cached = try await repository.listFolders(
            project: "app",
            environment: "prod",
            path: path,
            recursive: false
        )
        #expect(cached.isEmpty)
        #expect(await remote.listCallCount == 1)
    }

    @Test("Legacy non-empty folder rows remain cache hits without scope state")
    func legacyFolderRowsRemainCacheHits() async throws {
        let profileID = UUID()
        let cache = try BovedaCacheStore.inMemory()
        let scope = CacheScope(profileID: profileID, project: "app", environment: "prod")
        try await cache.upsertFolder(Folder(path: "/db", secretCount: 2), in: scope, syncedAt: .now)
        let connectivity = ConnectivityState()
        await connectivity.setOnline(false)
        let remote = CountingFoldersRepository()
        let repository = CachingFoldersRepository(
            remote: remote,
            cache: cache,
            profileID: profileID,
            isOnline: { await connectivity.isOnline }
        )

        let cached = try await repository.listFolders(project: "app", environment: "prod")

        #expect(cached.contains { $0.path == "/db" })
        #expect(await remote.listCallCount == 0)
    }

    @Test("Protocol refresh bypasses an empty cached folder scope")
    func protocolRefreshBypassesEmptyFolderCache() async throws {
        let remote = CountingFoldersRepository()
        let concrete = CachingFoldersRepository(
            remote: remote,
            cache: try BovedaCacheStore.inMemory(),
            profileID: UUID()
        )
        let repository: any FoldersRepository = concrete
        let path = SecretPath("/empty")

        _ = try await repository.listFolders(
            project: "app",
            environment: "prod",
            path: path,
            recursive: false
        )
        _ = try await repository.refreshFolders(
            project: "app",
            environment: "prod",
            path: path,
            recursive: false
        )

        #expect(await remote.listCallCount == 2)
    }

    @Test("CachingFoldersRepository serves cached folders offline and refuses offline mutations")
    func foldersCachingAndOfflineGuard() async throws {
        let profileID = UUID()
        let cache = try BovedaCacheStore.inMemory()
        let connectivity = ConnectivityState()
        let remoteFolders = InMemoryFoldersRepository(initialFolders: [
            SeededFolder(project: "app", environment: "prod", folder: Folder(path: .root, secretCount: 1)),
            SeededFolder(project: "app", environment: "prod", folder: Folder(path: "/db", secretCount: 2)),
        ])
        let foldersRepo = CachingFoldersRepository(
            remote: remoteFolders,
            cache: cache,
            profileID: profileID,
            isOnline: { await connectivity.isOnline }
        )

        let folders = try await foldersRepo.listFolders(project: "app", environment: "prod")
        #expect(folders.count == 2)

        _ = try await foldersRepo.createFolder(project: "app", environment: "prod", path: "/auth")

        await connectivity.setOnline(false)
        let offlineFolders = try await foldersRepo.listFolders(project: "app", environment: "prod")
        await foldersRepo.waitForPendingRevalidations()
        #expect(offlineFolders.map(\.path) == [.root, "/auth", "/db"])

        await #expect(throws: BovedaError.offlineReadOnly) {
            _ = try await foldersRepo.createFolder(project: "app", environment: "prod", path: "/blocked")
        }
        await #expect(throws: BovedaError.offlineReadOnly) {
            try await foldersRepo.deleteFolder(project: "app", environment: "prod", path: "/auth")
        }
    }

    @Test("CachingProjectsRepository serves cached projects offline and refuses offline mutations")
    func projectsCachingAndOfflineGuard() async throws {
        let profileID = UUID()
        let cache = try BovedaCacheStore.inMemory()
        let connectivity = ConnectivityState()
        let now = Date(timeIntervalSince1970: 1_700_000_000)

        let remoteProjects = InMemoryProjectsRepository(initialProjects: [
            Project(
                slug: "app",
                displayName: "App",
                description: "Core app",
                environments: [ProjectEnvironment(slug: "prod", folders: [.root, "/db"], createdAt: now)],
                createdAt: now,
                updatedAt: now
            ),
        ])
        let projectsRepo = CachingProjectsRepository(
            remote: remoteProjects,
            cache: cache,
            profileID: profileID,
            isOnline: { await connectivity.isOnline }
        )

        let projects = try await projectsRepo.listProjects()
        #expect(projects.count == 1)
        #expect(projects.first?.environments.map(\.slug) == ["prod"])

        _ = try await projectsRepo.createEnvironment(
            project: "app",
            input: CreateEnvironmentInput(slug: "staging")
        )

        await connectivity.setOnline(false)
        let offlineProject = try await projectsRepo.getProject(slug: "app")
        await projectsRepo.waitForPendingRevalidations()
        #expect(offlineProject.environments.map(\.slug) == ["prod", "staging"])

        await #expect(throws: BovedaError.offlineReadOnly) {
            _ = try await projectsRepo.createProject(CreateProjectInput(slug: "offline-proj"))
        }
        await #expect(throws: BovedaError.offlineReadOnly) {
            try await projectsRepo.deleteEnvironment(project: "app", environment: "staging")
        }
    }
}

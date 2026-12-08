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

@Suite("CachingFoldersAndProjectsTests")
struct CachingFoldersAndProjectsTests {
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

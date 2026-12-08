// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Initial folder seed entry for `InMemoryFoldersRepository`.
public struct SeededFolder: Sendable, Equatable {
    public let project: String
    public let environment: String
    public let folder: Folder

    public init(project: String, environment: String, folder: Folder) {
        self.project = project
        self.environment = environment
        self.folder = folder
    }
}

/// Thread-safe in-memory fake conforming to `FoldersRepository`.
public actor InMemoryFoldersRepository: FoldersRepository {
    private struct ScopeKey: Hashable, Sendable {
        let project: String
        let environment: String
    }

    private var foldersByScope: [ScopeKey: [SecretPath: Folder]] = [:]
    private var nextError: BovedaError?

    public init(initialFolders: [SeededFolder] = []) {
        for item in initialFolders {
            let scope = ScopeKey(project: item.project, environment: item.environment)
            foldersByScope[scope, default: [:]][item.folder.path] = item.folder
        }
    }

    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    private func consumeNextError() throws {
        if let error = nextError {
            nextError = nil
            throw error
        }
    }

    public func listFolders(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws -> [Folder] {
        try consumeNextError()
        let scope = ScopeKey(project: project, environment: environment)
        let map = foldersByScope[scope] ?? [.root: Folder(path: .root, secretCount: 0)]
        let filtered = map.values.filter { folder in
            if recursive {
                if path.isRoot {
                    return true
                }
                return folder.path == path || folder.path.rawValue.hasPrefix(path.rawValue + "/")
            } else {
                if folder.path == path {
                    return true
                }
                return folder.path.parent == path
            }
        }
        return filtered.sorted { $0.path < $1.path }
    }

    public func createFolder(
        project: String,
        environment: String,
        path: SecretPath
    ) async throws -> Folder {
        try consumeNextError()
        let scope = ScopeKey(project: project, environment: environment)
        var map = foldersByScope[scope] ?? [.root: Folder(path: .root, secretCount: 0)]
        var current = path
        while true {
            if map[current] == nil {
                map[current] = Folder(path: current, secretCount: 0)
            }
            guard let parent = current.parent else {
                break
            }
            current = parent
        }
        foldersByScope[scope] = map
        return map[path] ?? Folder(path: path, secretCount: 0)
    }

    public func deleteFolder(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws {
        try consumeNextError()
        guard !path.isRoot else {
            throw BovedaError.invalidInput(message: "Cannot delete root folder.")
        }
        let scope = ScopeKey(project: project, environment: environment)
        var map = foldersByScope[scope] ?? [:]
        guard let target = map[path] else {
            throw BovedaError.notFound
        }
        let prefix = path.rawValue + "/"
        let children = map.keys.filter { $0.rawValue.hasPrefix(prefix) }
        if !recursive && (!children.isEmpty || target.secretCount > 0) {
            throw BovedaError.folderNotEmpty
        }
        map.removeValue(forKey: path)
        for child in children {
            map.removeValue(forKey: child)
        }
        foldersByScope[scope] = map
    }
}

/// Thread-safe in-memory fake conforming to `ProjectsRepository`.
public actor InMemoryProjectsRepository: ProjectsRepository {
    private var projects: [String: Project] = [:]
    private var nextError: BovedaError?

    public init(initialProjects: [Project] = []) {
        for project in initialProjects {
            projects[project.slug] = project
        }
    }

    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    private func consumeNextError() throws {
        if let error = nextError {
            nextError = nil
            throw error
        }
    }

    public func listProjects() async throws -> [Project] {
        try consumeNextError()
        return projects.values.sorted { $0.slug < $1.slug }
    }

    public func getProject(slug: String) async throws -> Project {
        try consumeNextError()
        guard let project = projects[slug] else {
            throw BovedaError.notFound
        }
        return project
    }

    public func createProject(_ input: CreateProjectInput) async throws -> Project {
        try consumeNextError()
        guard projects[input.slug] == nil else {
            throw BovedaError.alreadyExists
        }
        let now = Date()
        let envSlugs = input.environments.isEmpty ? ["dev", "prod"] : input.environments
        let environments = envSlugs.sorted().map { slug in
            ProjectEnvironment(slug: slug, folders: [.root], createdAt: now)
        }
        let project = Project(
            slug: input.slug,
            displayName: input.displayName,
            description: input.description,
            environments: environments,
            createdAt: now,
            updatedAt: now
        )
        projects[input.slug] = project
        return project
    }

    public func updateProject(slug: String, input: UpdateProjectInput) async throws -> Project {
        try consumeNextError()
        guard let existing = projects[slug] else {
            throw BovedaError.notFound
        }
        let updated = Project(
            slug: existing.slug,
            displayName: input.displayName ?? existing.displayName,
            description: input.description ?? existing.description,
            environments: existing.environments,
            createdAt: existing.createdAt,
            updatedAt: Date()
        )
        projects[slug] = updated
        return updated
    }

    public func deleteProject(slug: String) async throws {
        try consumeNextError()
        guard projects.removeValue(forKey: slug) != nil else {
            throw BovedaError.notFound
        }
    }

    public func createEnvironment(project: String, input: CreateEnvironmentInput) async throws -> ProjectEnvironment {
        try consumeNextError()
        guard let existing = projects[project] else {
            throw BovedaError.notFound
        }
        if existing.environments.contains(where: { $0.slug == input.slug }) {
            throw BovedaError.alreadyExists
        }
        let now = Date()
        let created = ProjectEnvironment(
            slug: input.slug,
            description: input.description,
            folders: [.root],
            createdAt: now
        )
        let updatedEnvs = (existing.environments + [created]).sorted { $0.slug < $1.slug }
        projects[project] = Project(
            slug: existing.slug,
            displayName: existing.displayName,
            description: existing.description,
            environments: updatedEnvs,
            createdAt: existing.createdAt,
            updatedAt: now
        )
        return created
    }

    public func deleteEnvironment(project: String, environment: String) async throws {
        try consumeNextError()
        guard let existing = projects[project] else {
            throw BovedaError.notFound
        }
        guard existing.environments.contains(where: { $0.slug == environment }) else {
            throw BovedaError.notFound
        }
        let remaining = existing.environments.filter { $0.slug != environment }
        projects[project] = Project(
            slug: existing.slug,
            displayName: existing.displayName,
            description: existing.description,
            environments: remaining,
            createdAt: existing.createdAt,
            updatedAt: Date()
        )
    }
}

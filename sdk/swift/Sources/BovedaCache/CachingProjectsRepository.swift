// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Caching decorator over `ProjectsRepository` providing cache-first project & environment reads,
/// background revalidation, offline read fallback, and online-only mutations.
public final class CachingProjectsRepository: ProjectsRepository, Sendable {
    private let remote: any ProjectsRepository
    private let cache: BovedaCacheStore
    private let profileIDProvider: @Sendable () async -> UUID
    private let isOnline: @Sendable () async -> Bool
    private let onRevalidated: (@Sendable ([Project]) async -> Void)?
    private let clock: @Sendable () -> Date
    private let revalidationTracker = RevalidationTracker()

    public init(
        remote: any ProjectsRepository,
        cache: BovedaCacheStore,
        profileID: UUID,
        isOnline: @escaping @Sendable () async -> Bool = { true },
        onRevalidated: (@Sendable ([Project]) async -> Void)? = nil,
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
        remote: any ProjectsRepository,
        cache: BovedaCacheStore,
        profileIDProvider: @escaping @Sendable () async -> UUID,
        isOnline: @escaping @Sendable () async -> Bool = { true },
        onRevalidated: (@Sendable ([Project]) async -> Void)? = nil,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.remote = remote
        self.cache = cache
        self.profileIDProvider = profileIDProvider
        self.isOnline = isOnline
        self.onRevalidated = onRevalidated
        self.clock = clock
    }

    public func listProjects() async throws -> [Project] {
        let profileID = await profileIDProvider()
        let cached = try await cache.cachedProjects(profileID: profileID)
        if !cached.isEmpty {
            await scheduleListRevalidation(profileID: profileID)
            return cached
        }

        guard await isOnline() else {
            throw BovedaError.networkUnavailable
        }

        return try await fetchAndCacheProjects(profileID: profileID)
    }

    public func getProject(slug: String) async throws -> Project {
        let profileID = await profileIDProvider()
        if let cached = try await cache.cachedProject(profileID: profileID, slug: slug) {
            await scheduleSingleRevalidation(profileID: profileID, slug: slug)
            return cached
        }

        guard await isOnline() else {
            throw BovedaError.networkUnavailable
        }

        let project = try await remote.getProject(slug: slug)
        try await cache.upsertProject(project, profileID: profileID, syncedAt: clock())
        return project
    }

    /// Forces an inline remote refresh of cached projects and environments.
    public func revalidateProjects() async throws -> [Project] {
        guard await isOnline() else {
            throw BovedaError.networkUnavailable
        }
        let profileID = await profileIDProvider()
        return try await fetchAndCacheProjects(profileID: profileID)
    }

    /// Awaits completion of any in-flight background revalidation tasks.
    public func waitForPendingRevalidations() async {
        await revalidationTracker.waitForAll()
    }

    public func createProject(_ input: CreateProjectInput) async throws -> Project {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        let created: Project
        do {
            created = try await remote.createProject(input)
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }
        let profileID = await profileIDProvider()
        try? await cache.upsertProject(created, profileID: profileID, syncedAt: clock())
        return created
    }

    public func updateProject(slug: String, input: UpdateProjectInput) async throws -> Project {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        let updated: Project
        do {
            updated = try await remote.updateProject(slug: slug, input: input)
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }
        let profileID = await profileIDProvider()
        try? await cache.upsertProject(updated, profileID: profileID, syncedAt: clock())
        return updated
    }

    public func deleteProject(slug: String) async throws {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        do {
            try await remote.deleteProject(slug: slug)
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }
        let profileID = await profileIDProvider()
        try? await cache.removeProject(profileID: profileID, slug: slug)
    }

    public func createEnvironment(
        project: String,
        input: CreateEnvironmentInput
    ) async throws -> ProjectEnvironment {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        let created: ProjectEnvironment
        do {
            created = try await remote.createEnvironment(project: project, input: input)
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }
        let profileID = await profileIDProvider()
        try? await cache.upsertEnvironment(created, profileID: profileID, projectSlug: project)
        return created
    }

    public func deleteEnvironment(project: String, environment: String) async throws {
        guard await isOnline() else {
            throw BovedaError.offlineReadOnly
        }
        do {
            try await remote.deleteEnvironment(project: project, environment: environment)
        } catch BovedaError.networkUnavailable {
            throw BovedaError.offlineReadOnly
        }
        let profileID = await profileIDProvider()
        try? await cache.removeEnvironment(
            profileID: profileID,
            projectSlug: project,
            environmentSlug: environment
        )
    }

    private func fetchAndCacheProjects(profileID: UUID) async throws -> [Project] {
        let projects = try await remote.listProjects()
        try await cache.replaceProjects(projects, profileID: profileID, syncedAt: clock())
        return projects
    }

    private func scheduleListRevalidation(profileID: UUID) async {
        await revalidationTracker.schedule { [self] in
            guard await isOnline() else {
                return
            }
            guard let updated = try? await fetchAndCacheProjects(profileID: profileID) else {
                return
            }
            await onRevalidated?(updated)
        }
    }

    private func scheduleSingleRevalidation(profileID: UUID, slug: String) async {
        await revalidationTracker.schedule { [self] in
            guard await isOnline() else {
                return
            }
            guard let updated = try? await remote.getProject(slug: slug) else {
                return
            }
            try? await cache.upsertProject(updated, profileID: profileID, syncedAt: clock())
        }
    }
}

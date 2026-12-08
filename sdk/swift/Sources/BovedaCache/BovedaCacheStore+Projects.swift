// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import SwiftData

extension BovedaCacheStore {
    public func cachedProjects(profileID: UUID) throws -> [Project] {
        let targetID = profileID
        let descriptor = FetchDescriptor<CachedProject>(
            predicate: #Predicate { $0.profileID == targetID }
        )
        return try modelContext.fetch(descriptor)
            .map { $0.toDomain() }
            .sorted { $0.slug < $1.slug }
    }

    public func cachedProject(profileID: UUID, slug: String) throws -> Project? {
        let targetID = profileID
        let descriptor = FetchDescriptor<CachedProject>(
            predicate: #Predicate { $0.profileID == targetID && $0.slug == slug }
        )
        return try modelContext.fetch(descriptor).first?.toDomain()
    }

    public func replaceProjects(_ projects: [Project], profileID: UUID, syncedAt: Date) throws {
        let targetID = profileID
        let envDescriptor = FetchDescriptor<CachedEnvironment>(
            predicate: #Predicate { $0.profileID == targetID }
        )
        for env in try modelContext.fetch(envDescriptor) {
            modelContext.delete(env)
        }

        let projectDescriptor = FetchDescriptor<CachedProject>(
            predicate: #Predicate { $0.profileID == targetID }
        )
        for project in try modelContext.fetch(projectDescriptor) {
            modelContext.delete(project)
        }

        for project in projects {
            insertProjectGraph(project, profileID: profileID, syncedAt: syncedAt)
        }

        try modelContext.save()
    }

    public func upsertProject(_ project: Project, profileID: UUID, syncedAt: Date) throws {
        let targetID = profileID
        let slug = project.slug

        let envDescriptor = FetchDescriptor<CachedEnvironment>(
            predicate: #Predicate { $0.profileID == targetID && $0.projectSlug == slug }
        )
        for env in try modelContext.fetch(envDescriptor) {
            modelContext.delete(env)
        }

        let projectDescriptor = FetchDescriptor<CachedProject>(
            predicate: #Predicate { $0.profileID == targetID && $0.slug == slug }
        )
        for existing in try modelContext.fetch(projectDescriptor) {
            modelContext.delete(existing)
        }

        insertProjectGraph(project, profileID: profileID, syncedAt: syncedAt)
        try modelContext.save()
    }

    public func removeProject(profileID: UUID, slug: String) throws {
        let targetID = profileID

        let secretDescriptor = FetchDescriptor<CachedSecretMetadata>(
            predicate: #Predicate { $0.profileID == targetID && $0.projectSlug == slug }
        )
        for item in try modelContext.fetch(secretDescriptor) {
            modelContext.delete(item)
        }

        let folderDescriptor = FetchDescriptor<CachedFolder>(
            predicate: #Predicate { $0.profileID == targetID && $0.projectSlug == slug }
        )
        for item in try modelContext.fetch(folderDescriptor) {
            modelContext.delete(item)
        }

        let envDescriptor = FetchDescriptor<CachedEnvironment>(
            predicate: #Predicate { $0.profileID == targetID && $0.projectSlug == slug }
        )
        for item in try modelContext.fetch(envDescriptor) {
            modelContext.delete(item)
        }

        let projectDescriptor = FetchDescriptor<CachedProject>(
            predicate: #Predicate { $0.profileID == targetID && $0.slug == slug }
        )
        for item in try modelContext.fetch(projectDescriptor) {
            modelContext.delete(item)
        }

        try modelContext.save()
    }

    public func upsertEnvironment(
        _ environment: ProjectEnvironment,
        profileID: UUID,
        projectSlug: String
    ) throws {
        let targetID = profileID
        let projectDescriptor = FetchDescriptor<CachedProject>(
            predicate: #Predicate { $0.profileID == targetID && $0.slug == projectSlug }
        )
        let parentProject = try modelContext.fetch(projectDescriptor).first

        let envSlug = environment.slug
        let envDescriptor = FetchDescriptor<CachedEnvironment>(
            predicate: #Predicate {
                $0.profileID == targetID && $0.projectSlug == projectSlug && $0.slug == envSlug
            }
        )

        if let existing = try modelContext.fetch(envDescriptor).first {
            existing.name = environment.slug
            existing.environmentDescription = environment.description
            existing.folderPathsText = CachedEnvironment.encodeFolderPaths(environment.folders)
            existing.createdAt = environment.createdAt
            existing.project = parentProject
        } else {
            let existingOrder = parentProject?.environments.map(\.sortOrder).max() ?? -1
            let model = CachedEnvironment(
                profileID: profileID,
                projectSlug: projectSlug,
                slug: environment.slug,
                name: environment.slug,
                environmentDescription: environment.description,
                folderPathsText: CachedEnvironment.encodeFolderPaths(environment.folders),
                sortOrder: existingOrder + 1,
                createdAt: environment.createdAt,
                project: parentProject
            )
            modelContext.insert(model)
            parentProject?.environments.append(model)
        }

        try modelContext.save()
    }

    public func removeEnvironment(
        profileID: UUID,
        projectSlug: String,
        environmentSlug: String
    ) throws {
        let targetID = profileID

        let secretDescriptor = FetchDescriptor<CachedSecretMetadata>(
            predicate: #Predicate {
                $0.profileID == targetID
                    && $0.projectSlug == projectSlug
                    && $0.environmentSlug == environmentSlug
            }
        )
        for item in try modelContext.fetch(secretDescriptor) {
            modelContext.delete(item)
        }

        let folderDescriptor = FetchDescriptor<CachedFolder>(
            predicate: #Predicate {
                $0.profileID == targetID
                    && $0.projectSlug == projectSlug
                    && $0.environmentSlug == environmentSlug
            }
        )
        for item in try modelContext.fetch(folderDescriptor) {
            modelContext.delete(item)
        }

        let envDescriptor = FetchDescriptor<CachedEnvironment>(
            predicate: #Predicate {
                $0.profileID == targetID
                    && $0.projectSlug == projectSlug
                    && $0.slug == environmentSlug
            }
        )
        for item in try modelContext.fetch(envDescriptor) {
            modelContext.delete(item)
        }

        try modelContext.save()
    }

    private func insertProjectGraph(_ project: Project, profileID: UUID, syncedAt: Date) {
        let cachedProject = CachedProject(
            profileID: profileID,
            slug: project.slug,
            name: project.displayName ?? project.slug,
            displayName: project.displayName,
            projectDescription: project.description,
            createdAt: project.createdAt,
            updatedAt: project.updatedAt,
            syncedAt: syncedAt
        )
        modelContext.insert(cachedProject)

        for (index, environment) in project.environments.enumerated() {
            let cachedEnv = CachedEnvironment(
                profileID: profileID,
                projectSlug: project.slug,
                slug: environment.slug,
                name: environment.slug,
                environmentDescription: environment.description,
                folderPathsText: CachedEnvironment.encodeFolderPaths(environment.folders),
                sortOrder: index,
                createdAt: environment.createdAt,
                project: cachedProject
            )
            modelContext.insert(cachedEnv)
            cachedProject.environments.append(cachedEnv)
        }
    }
}

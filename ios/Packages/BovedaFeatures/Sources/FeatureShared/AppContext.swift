// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import Observation

/// Global project and environment selection shared across tabs and the iPad sidebar.
///
/// Only non-sensitive slugs are persisted in `UserDefaults`.
@Observable
public final class AppContext {
    private static let projectSlugKey = "boveda.context.projectSlug"
    private static let environmentSlugKey = "boveda.context.environmentSlug"

    private let userDefaults: UserDefaults

    public var projects: [Project]
    public var selectedProjectSlug: String? {
        didSet {
            persistSelection()
        }
    }
    public var selectedEnvironmentSlug: String? {
        didSet {
            persistSelection()
        }
    }
    public var isOffline: Bool
    public var isLoadingProjects: Bool
    public var lastError: BovedaError?

    public init(
        userDefaults: UserDefaults = .standard,
        projects: [Project] = [],
        isOffline: Bool = false
    ) {
        self.userDefaults = userDefaults
        self.projects = projects
        self.selectedProjectSlug = userDefaults.string(forKey: Self.projectSlugKey)
        self.selectedEnvironmentSlug = userDefaults.string(forKey: Self.environmentSlugKey)
        self.isOffline = isOffline
        self.isLoadingProjects = false
    }

    public var selectedProject: Project? {
        guard let slug = selectedProjectSlug else { return projects.first }
        return projects.first { $0.slug == slug } ?? projects.first
    }

    public var selectedEnvironment: ProjectEnvironment? {
        guard let project = selectedProject else { return nil }
        guard let slug = selectedEnvironmentSlug else { return project.environments.first }
        return project.environments.first { $0.slug == slug } ?? project.environments.first
    }

    public var resolvedProjectSlug: String? {
        selectedProject?.slug ?? selectedProjectSlug
    }

    public var resolvedEnvironmentSlug: String? {
        selectedEnvironment?.slug ?? selectedEnvironmentSlug
    }

    public var displayProjectName: String {
        if let displayName = selectedProject?.displayName, !displayName.isEmpty {
            return displayName
        }
        return selectedProject?.slug ?? selectedProjectSlug ?? "No project"
    }

    public var displayEnvironmentName: String {
        selectedEnvironment?.slug ?? selectedEnvironmentSlug ?? "No env"
    }

    public func select(projectSlug: String, environmentSlug: String?) {
        selectedProjectSlug = projectSlug
        if let environmentSlug {
            selectedEnvironmentSlug = environmentSlug
        } else if let project = projects.first(where: { $0.slug == projectSlug }) {
            selectedEnvironmentSlug = project.environments.first?.slug
        } else {
            selectedEnvironmentSlug = nil
        }
    }

    public func loadProjects(using repository: any ProjectsRepository) async {
        isLoadingProjects = true
        defer { isLoadingProjects = false }

        do {
            let loaded = try await repository.listProjects()
            projects = loaded
            lastError = nil
            isOffline = false
            reconcileSelection()
        } catch let error as BovedaError {
            lastError = error
            if error == .networkUnavailable || error == .offlineReadOnly {
                isOffline = true
            }
        } catch {
            lastError = .transport(message: error.localizedDescription)
        }
    }

    public func reconcileSelection() {
        guard !projects.isEmpty else {
            selectedProjectSlug = nil
            selectedEnvironmentSlug = nil
            return
        }

        let currentProject: Project
        if let existing = selectedProjectSlug,
           let matched = projects.first(where: { $0.slug == existing }) {
            currentProject = matched
        } else {
            currentProject = projects[0]
            selectedProjectSlug = currentProject.slug
        }

        if let existingEnv = selectedEnvironmentSlug,
           currentProject.environments.contains(where: { $0.slug == existingEnv }) {
            return
        }
        selectedEnvironmentSlug = currentProject.environments.first?.slug
    }

    public func reset() {
        projects = []
        selectedProjectSlug = nil
        selectedEnvironmentSlug = nil
        isOffline = false
        lastError = nil
        userDefaults.removeObject(forKey: Self.projectSlugKey)
        userDefaults.removeObject(forKey: Self.environmentSlugKey)
    }

    private func persistSelection() {
        if let selectedProjectSlug, !selectedProjectSlug.isEmpty {
            userDefaults.set(selectedProjectSlug, forKey: Self.projectSlugKey)
        } else {
            userDefaults.removeObject(forKey: Self.projectSlugKey)
        }

        if let selectedEnvironmentSlug, !selectedEnvironmentSlug.isEmpty {
            userDefaults.set(selectedEnvironmentSlug, forKey: Self.environmentSlugKey)
        } else {
            userDefaults.removeObject(forKey: Self.environmentSlugKey)
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import Observation

/// View model managing Boveda projects and environments, enforcing slug typing and biometric gates on deletes.
@Observable
public final class ProjectsViewModel {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    public private(set) var projects: [Project] = []
    public private(set) var selectedProject: Project?
    public private(set) var isLoading = false
    public private(set) var isSaving = false
    public private(set) var policyDeniedReason: String?
    public private(set) var isOffline = false
    public private(set) var errorMessage: String?

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
    }

    public func loadProjects() async {
        isLoading = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isLoading = false }

        do {
            let loaded = try await dependencies.projects.listProjects()
            projects = loaded
            isOffline = false
            await appContext.loadProjects(using: dependencies.projects)
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func loadProject(slug: String) async {
        isLoading = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isLoading = false }

        do {
            let loaded = try await dependencies.projects.getProject(slug: slug)
            selectedProject = loaded
            isOffline = false
            updateLocalProjectCache(loaded)
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    @discardableResult
    public func createProject(
        slug: String,
        displayName: String?,
        description: String?,
        environments: [String]
    ) async throws -> Project {
        let trimmedSlug = slug.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedSlug.isEmpty else {
            let error = BovedaError.invalidInput(message: "Project slug is required.")
            errorMessage = error.localizedDescription
            throw error
        }

        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        let cleanedEnvironments = environments
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let input = CreateProjectInput(
            slug: trimmedSlug,
            displayName: normalizedOptional(displayName),
            description: normalizedOptional(description),
            environments: cleanedEnvironments
        )

        do {
            let created = try await dependencies.projects.createProject(input)
            projects = try await dependencies.projects.listProjects()
            await appContext.loadProjects(using: dependencies.projects)
            return created
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func updateProject(
        slug: String,
        displayName: String?,
        description: String?
    ) async throws -> Project {
        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        let input = UpdateProjectInput(
            displayName: normalizedOptional(displayName),
            description: normalizedOptional(description)
        )

        do {
            let updated = try await dependencies.projects.updateProject(slug: slug, input: input)
            selectedProject = updated
            projects = try await dependencies.projects.listProjects()
            await appContext.loadProjects(using: dependencies.projects)
            return updated
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Deletes a project only after verifying BOTH exact slug confirmation AND biometric authentication.
    public func deleteProject(slug: String, typedConfirmation: String) async throws {
        guard DangerConfirmValidation.canConfirm(input: typedConfirmation, requiredText: slug) else {
            let error = BovedaError.invalidInput(message: "Type \"\(slug)\" exactly to confirm deletion.")
            errorMessage = error.localizedDescription
            throw error
        }

        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Authenticate to permanently delete project \(slug)"
            )
            try await dependencies.projects.deleteProject(slug: slug)
            if selectedProject?.slug == slug {
                selectedProject = nil
            }
            projects = try await dependencies.projects.listProjects()
            await appContext.loadProjects(using: dependencies.projects)
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func createEnvironment(
        projectSlug: String,
        environmentSlug: String,
        description: String?
    ) async throws -> ProjectEnvironment {
        let trimmedSlug = environmentSlug.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedSlug.isEmpty else {
            let error = BovedaError.invalidInput(message: "Environment slug is required.")
            errorMessage = error.localizedDescription
            throw error
        }

        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        let input = CreateEnvironmentInput(
            slug: trimmedSlug,
            description: normalizedOptional(description)
        )

        do {
            let created = try await dependencies.projects.createEnvironment(project: projectSlug, input: input)
            let refreshed = try await dependencies.projects.getProject(slug: projectSlug)
            selectedProject = refreshed
            updateLocalProjectCache(refreshed)
            await appContext.loadProjects(using: dependencies.projects)
            return created
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Deletes an environment only after verifying BOTH exact slug confirmation AND biometric authentication.
    public func deleteEnvironment(
        projectSlug: String,
        environmentSlug: String,
        typedConfirmation: String
    ) async throws {
        guard DangerConfirmValidation.canConfirm(input: typedConfirmation, requiredText: environmentSlug) else {
            let error = BovedaError.invalidInput(
                message: "Type \"\(environmentSlug)\" exactly to confirm deletion."
            )
            errorMessage = error.localizedDescription
            throw error
        }

        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Authenticate to delete environment \(environmentSlug) from \(projectSlug)"
            )
            try await dependencies.projects.deleteEnvironment(
                project: projectSlug,
                environment: environmentSlug
            )
            let refreshed = try await dependencies.projects.getProject(slug: projectSlug)
            selectedProject = refreshed
            updateLocalProjectCache(refreshed)
            await appContext.loadProjects(using: dependencies.projects)
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    private func updateLocalProjectCache(_ updated: Project) {
        if let index = projects.firstIndex(where: { $0.slug == updated.slug }) {
            projects[index] = updated
        } else {
            projects.append(updated)
            projects.sort { $0.slug < $1.slug }
        }
    }

    private func normalizedOptional(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func handleError(_ error: BovedaError) {
        switch error {
        case .forbidden(let reason):
            policyDeniedReason = reason.isEmpty ? "Access denied by vault policy." : reason
        case .networkUnavailable, .offlineReadOnly:
            isOffline = true
            appContext.isOffline = true
        case .credentialInvalidated(let reason):
            errorMessage = error.localizedDescription
            Task { await dependencies.onCredentialInvalidated(reason) }
        default:
            errorMessage = error.localizedDescription
        }
    }
}

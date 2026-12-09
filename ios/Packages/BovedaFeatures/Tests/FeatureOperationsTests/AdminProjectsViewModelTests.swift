// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureAdmin
import Foundation
import Testing

@Suite("AdminProjectsViewModel")
struct AdminProjectsViewModelTests {
    @Test("Creates and updates projects and refreshes AppContext")
    func createsAndUpdatesProjects() async throws {
        let fixture = OperationsTestFixture()
        let viewModel = ProjectsViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )

        await viewModel.loadProjects()
        #expect(viewModel.projects.count == 2)
        #expect(fixture.appContext.projects.count == 2)

        let created = try await viewModel.createProject(
            slug: "billing",
            displayName: "Billing Services",
            description: "Payment webhooks",
            environments: ["staging", "prod"]
        )
        #expect(created.slug == "billing")
        #expect(viewModel.projects.contains(where: { $0.slug == "billing" }))
        #expect(fixture.appContext.projects.contains(where: { $0.slug == "billing" }))

        let updated = try await viewModel.updateProject(
            slug: "billing",
            displayName: "Billing Platform",
            description: "Updated description"
        )
        #expect(updated.displayName == "Billing Platform")
        #expect(viewModel.selectedProject?.displayName == "Billing Platform")
    }

    @Test("Deleting a project requires both exact slug confirmation and biometric auth")
    func deleteProjectRequiresSlugAndBiometrics() async throws {
        let fixture = OperationsTestFixture()
        let viewModel = ProjectsViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )
        await viewModel.loadProjects()

        // Mismatched slug fails before biometric prompt or deletion.
        await #expect(throws: BovedaError.self) {
            try await viewModel.deleteProject(slug: "games", typedConfirmation: "game")
        }
        let reasonsAfterMismatch = await fixture.fakeEnvironment.biometricGate.recordedReasons
        #expect(reasonsAfterMismatch.isEmpty)
        let remainingAfterMismatch = try await fixture.fakeEnvironment.projects.listProjects()
        #expect(remainingAfterMismatch.contains(where: { $0.slug == "games" }))

        // Failed biometric auth prevents deletion even with exact slug.
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(.unauthorized())
        await #expect(throws: BovedaError.unauthorized()) {
            try await viewModel.deleteProject(slug: "games", typedConfirmation: "games")
        }
        let remainingAfterBiometricFailure = try await fixture.fakeEnvironment.projects.listProjects()
        #expect(remainingAfterBiometricFailure.contains(where: { $0.slug == "games" }))

        // Exact slug + passing biometric auth deletes project and refreshes AppContext.
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(nil)
        try await viewModel.deleteProject(slug: "games", typedConfirmation: "games")

        #expect(!viewModel.projects.contains(where: { $0.slug == "games" }))
        #expect(!fixture.appContext.projects.contains(where: { $0.slug == "games" }))
    }

    @Test("Creating and deleting an environment enforces slug match and biometric auth")
    func createAndDeleteEnvironment() async throws {
        let fixture = OperationsTestFixture()
        let viewModel = ProjectsViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )

        let createdEnv = try await viewModel.createEnvironment(
            projectSlug: "platform",
            environmentSlug: "qa",
            description: "QA environment"
        )
        #expect(createdEnv.slug == "qa")
        #expect(viewModel.selectedProject?.environments.contains(where: { $0.slug == "qa" }) == true)

        // Wrong slug rejected.
        await #expect(throws: BovedaError.self) {
            try await viewModel.deleteEnvironment(
                projectSlug: "platform",
                environmentSlug: "qa",
                typedConfirmation: "prod"
            )
        }

        // Biometric failure rejected.
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(.unauthorized())
        await #expect(throws: BovedaError.unauthorized()) {
            try await viewModel.deleteEnvironment(
                projectSlug: "platform",
                environmentSlug: "qa",
                typedConfirmation: "qa"
            )
        }
        let afterFailure = try await fixture.fakeEnvironment.projects.getProject(slug: "platform")
        #expect(afterFailure.environments.contains(where: { $0.slug == "qa" }))

        // Exact slug + biometric success removes environment and refreshes AppContext.
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(nil)
        try await viewModel.deleteEnvironment(
            projectSlug: "platform",
            environmentSlug: "qa",
            typedConfirmation: "qa"
        )
        #expect(viewModel.selectedProject?.environments.contains(where: { $0.slug == "qa" }) == false)
        let contextPlatform = fixture.appContext.projects.first(where: { $0.slug == "platform" })
        #expect(contextPlatform?.environments.contains(where: { $0.slug == "qa" }) == false)
    }
}

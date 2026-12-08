// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureShared
import Foundation
import Testing

@Suite("AppContext")
struct AppContextTests {
    @Test("Persists project and environment slugs in UserDefaults across instances")
    func persistsSelectionAcrossInstances() {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let first = AppContext(userDefaults: defaults)
        first.select(projectSlug: "platform", environmentSlug: "prod")

        let restored = AppContext(userDefaults: defaults)
        #expect(restored.selectedProjectSlug == "platform")
        #expect(restored.selectedEnvironmentSlug == "prod")
        #expect(restored.resolvedProjectSlug == "platform")
        #expect(restored.resolvedEnvironmentSlug == "prod")
    }

    @Test("Reconciles stale project and environment selections against loaded projects")
    func reconcilesInvalidSelections() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let context = AppContext(userDefaults: defaults)
        context.select(projectSlug: "removed-project", environmentSlug: "ghost-env")

        await context.loadProjects(using: env.projects)

        #expect(!context.projects.isEmpty)
        #expect(context.selectedProjectSlug == context.projects[0].slug)
        #expect(context.selectedEnvironmentSlug == context.projects[0].environments.first?.slug)
        #expect(!context.isOffline)
        #expect(context.lastError == nil)
    }

    @Test("Selecting a project with nil environment picks its first environment")
    func selectProjectAutoPicksFirstEnvironment() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let context = AppContext(userDefaults: defaults)
        await context.loadProjects(using: env.projects)

        context.select(projectSlug: "platform", environmentSlug: nil)
        #expect(context.selectedProjectSlug == "platform")
        #expect(context.selectedEnvironmentSlug == "dev")
        #expect(context.displayProjectName == "Platform")
        #expect(context.displayEnvironmentName == "dev")
    }

    @Test("Marks offline when loading projects fails with networkUnavailable")
    func setsOfflineOnNetworkFailure() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        await env.projects.setNextError(.networkUnavailable)

        let context = AppContext(userDefaults: defaults)
        await context.loadProjects(using: env.projects)

        #expect(context.isOffline)
        #expect(context.lastError == .networkUnavailable)
    }

    @Test("Reset clears loaded state and removes persisted UserDefaults slugs")
    func resetClearsStateAndPersistence() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let context = AppContext(userDefaults: defaults, isOffline: true)
        await context.loadProjects(using: env.projects)
        context.select(projectSlug: "platform", environmentSlug: "prod")

        context.reset()

        #expect(context.projects.isEmpty)
        #expect(context.selectedProjectSlug == nil)
        #expect(context.selectedEnvironmentSlug == nil)
        #expect(!context.isOffline)
        #expect(context.lastError == nil)

        let fresh = AppContext(userDefaults: defaults)
        #expect(fresh.selectedProjectSlug == nil)
        #expect(fresh.selectedEnvironmentSlug == nil)
    }
}

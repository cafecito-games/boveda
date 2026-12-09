// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureBrowse
import FeatureShared
import Foundation
import Testing

@Suite("BrowseViewModel")
struct BrowseViewModelTests {
    @Test("Navigates nested folder paths, maintains breadcrumbs, and fetches metadata without values")
    func folderNavigationAndBreadcrumbs() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults)
        await appContext.loadProjects(using: env.projects)
        appContext.select(projectSlug: "platform", environmentSlug: "prod")

        let viewModel = BrowseViewModel(dependencies: dependencies, appContext: appContext)
        await viewModel.refresh()

        #expect(viewModel.currentPath == .root)
        #expect(viewModel.breadcrumbSegments == [.root])
        #expect(viewModel.folders.map(\.path) == [SecretPath("/database"), SecretPath("/services")])
        #expect(viewModel.secrets.isEmpty)

        await viewModel.navigate(to: SecretPath("/services/auth"))
        #expect(viewModel.breadcrumbSegments == [.root, SecretPath("/services"), SecretPath("/services/auth")])
        #expect(viewModel.secrets.map(\.name) == ["db_password", "tls_ticket_key"])

        await viewModel.navigateUp()
        #expect(viewModel.currentPath == SecretPath("/services"))

        let listCalls = await spySecrets.listCalls
        #expect(!listCalls.isEmpty)
        #expect(listCalls.allSatisfy { !$0.includeValues })
    }

    @Test("Scoped search finds matching folders and secret metadata recursively without fetching values")
    func scopedMetadataSearch() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults)
        await appContext.loadProjects(using: env.projects)
        appContext.select(projectSlug: "platform", environmentSlug: "prod")

        let viewModel = BrowseViewModel(dependencies: dependencies, appContext: appContext)
        viewModel.searchText = "tls"
        await viewModel.performSearch()

        #expect(viewModel.searchSecretResults.map(\.name) == ["tls_ticket_key"])
        #expect(BrowseViewModel.metadataSearchNotice.contains("secret values are never cached or indexed"))

        let listCalls = await spySecrets.listCalls
        #expect(listCalls.allSatisfy { !$0.includeValues })
    }

    @Test("Offline mode allows cached reads while disabling folder creation and secret deletion")
    func offlineReadsWorkAndWritesRefused() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults)
        await appContext.loadProjects(using: env.projects)
        appContext.select(projectSlug: "platform", environmentSlug: "prod")
        appContext.isOffline = true

        let viewModel = BrowseViewModel(
            dependencies: dependencies,
            appContext: appContext,
            initialPath: SecretPath("/services/auth")
        )
        await viewModel.refresh()

        #expect(viewModel.isOffline)
        #expect(!viewModel.canMutate)
        #expect(viewModel.secrets.map(\.name) == ["db_password", "tls_ticket_key"])

        let created = await viewModel.createFolder(named: "offline-blocked")
        #expect(!created)
        #expect(viewModel.errorMessage == BovedaError.offlineReadOnly.localizedDescription)

        let targetSecret = viewModel.secrets[0]
        await #expect(throws: BovedaError.offlineReadOnly) {
            try await viewModel.deleteSecret(targetSecret)
        }
        let deleteCount = await spySecrets.deleteSecretCount
        #expect(deleteCount == 0)
    }

    @Test("Policy denial preserves the evaluator's exact reason string verbatim")
    func policyDenialReasonPreservedVerbatim() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let exactReason = "identity is restricted to private listener (network_scope=private_only)"
        await env.secrets.setNextError(.forbidden(reason: exactReason))

        let dependencies = FeatureBrowseTestFactory.makeDependencies(environment: env)
        let appContext = AppContext(userDefaults: defaults)
        await appContext.loadProjects(using: env.projects)
        appContext.select(projectSlug: "platform", environmentSlug: "prod")

        let viewModel = BrowseViewModel(dependencies: dependencies, appContext: appContext)
        await viewModel.refresh()

        #expect(viewModel.policyDeniedReason == exactReason)
    }

    @Test("Deleting a secret requires biometric confirmation before calling repository")
    func deleteSecretRequiresBiometrics() async throws {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        await env.biometricGate.setErrorToThrow(.unauthorized())

        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults)
        await appContext.loadProjects(using: env.projects)
        appContext.select(projectSlug: "platform", environmentSlug: "prod")

        let viewModel = BrowseViewModel(
            dependencies: dependencies,
            appContext: appContext,
            initialPath: SecretPath("/services/auth")
        )
        await viewModel.refresh()
        let target = try #require(viewModel.secrets.first)

        await #expect(throws: BovedaError.unauthorized()) {
            try await viewModel.deleteSecret(target)
        }
        let deleteCountAfterDenied = await spySecrets.deleteSecretCount
        #expect(deleteCountAfterDenied == 0)

        await env.biometricGate.setErrorToThrow(nil)
        try await viewModel.deleteSecret(target)
        let deleteCountAfterAllowed = await spySecrets.deleteSecretCount
        #expect(deleteCountAfterAllowed == 1)
    }
}

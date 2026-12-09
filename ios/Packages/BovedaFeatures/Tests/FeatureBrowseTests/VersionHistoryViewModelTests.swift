// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureBrowse
import FeatureShared
import Foundation
import Testing

@Suite("VersionHistoryViewModel")
struct VersionHistoryViewModelTests {
    private func seedMultiVersionSecret(in env: BovedaFakeEnvironment) async throws -> SecretMetadata {
        let path = SecretPath("/services/auth")
        let created = try await env.secrets.putSecret(
            project: "platform",
            environment: "prod",
            name: "api_key",
            input: PutSecretInput(
                path: path,
                value: SecretValue(utf8: "key-v1"),
                contentType: "text/plain",
                notes: "Initial key"
            )
        )
        return try await env.secrets.putSecret(
            project: "platform",
            environment: "prod",
            name: "api_key",
            input: PutSecretInput(
                path: path,
                value: SecretValue(utf8: "key-v2-rotated"),
                contentType: "text/plain",
                notes: "Rotated key",
                expectedVersion: created.version
            )
        )
    }

    @Test("Loads versions sorted newest-first without fetching historical values")
    func loadsVersionsNewestFirst() async throws {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let latest = try await seedMultiVersionSecret(in: env)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(environment: env)
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = VersionHistoryViewModel(
            metadata: latest,
            dependencies: dependencies,
            appContext: appContext
        )

        await viewModel.loadVersions()

        #expect(viewModel.currentVersion == 2)
        #expect(viewModel.versions.map(\.version) == [2, 1])
        #expect(viewModel.versions.allSatisfy { $0.value == nil })
    }

    @Test("Rollback requires biometric authentication before mutating secret")
    func rollbackRequiresBiometrics() async throws {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let latest = try await seedMultiVersionSecret(in: env)
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        await env.biometricGate.setErrorToThrow(.unauthorized())

        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = VersionHistoryViewModel(
            metadata: latest,
            dependencies: dependencies,
            appContext: appContext
        )
        await viewModel.loadVersions()

        await #expect(throws: BovedaError.unauthorized()) {
            try await viewModel.rollback(to: 1)
        }
        let rollbackCountBefore = await spySecrets.rollbackCount
        #expect(rollbackCountBefore == 0)

        await env.biometricGate.setErrorToThrow(nil)
        let rolledBack = try await viewModel.rollback(to: 1)

        #expect(rolledBack.version == 3)
        #expect(viewModel.currentVersion == 3)
        #expect(viewModel.versions.map(\.version) == [3, 2, 1])

        let rollbackCountAfter = await spySecrets.rollbackCount
        #expect(rollbackCountAfter == 1)
        let reasons = await env.biometricGate.recordedReasons
        #expect(reasons.count == 2)
    }

    @Test("Offline rollback is refused without biometric prompt or write")
    func offlineRollbackRefused() async throws {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let latest = try await seedMultiVersionSecret(in: env)
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults, isOffline: true)

        let viewModel = VersionHistoryViewModel(
            metadata: latest,
            dependencies: dependencies,
            appContext: appContext
        )

        await #expect(throws: BovedaError.offlineReadOnly) {
            try await viewModel.rollback(to: 1)
        }
        let reasons = await env.biometricGate.recordedReasons
        #expect(reasons.isEmpty)
        let rollbackCount = await spySecrets.rollbackCount
        #expect(rollbackCount == 0)
    }
}

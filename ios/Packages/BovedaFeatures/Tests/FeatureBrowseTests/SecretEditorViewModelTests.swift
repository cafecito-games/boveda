// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureBrowse
import FeatureShared
import Foundation
import Testing

@Suite("SecretEditorViewModel")
struct SecretEditorViewModelTests {
    private func makeExistingMetadata(version: Int = 2) -> SecretMetadata {
        SecretMetadata(
            project: "platform",
            environment: "prod",
            path: SecretPath("/services/auth"),
            name: "db_password",
            version: version,
            contentType: "text/plain",
            notes: "Rotated production database password",
            byteLength: 20,
            sha256: "8a429e3c9285c177c6baeacf7b6de3d5fb69f2dabd2e3fe6284e610196e8b06c",
            createdAt: Date(timeIntervalSince1970: 1_768_478_400),
            updatedAt: Date(timeIntervalSince1970: 1_768_482_000),
            createdBy: "boveda-ios-iphone",
            updatedBy: "boveda-ios-iphone"
        )
    }

    @Test("Edit mode sends expectedVersion on save and clears draft from memory on success")
    func editSendsExpectedVersion() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = SecretEditorViewModel(
            mode: .edit(existing: makeExistingMetadata(version: 2)),
            project: "platform",
            environment: "prod",
            dependencies: dependencies,
            appContext: appContext
        )
        viewModel.valueText = "updated-secret-value-v3"

        let saved = await viewModel.save()

        #expect(saved?.version == 3)
        #expect(viewModel.valueText.isEmpty)
        #expect(viewModel.conflictState == nil)

        let putCalls = await spySecrets.putCalls
        #expect(putCalls.count == 1)
        #expect(putCalls.first?.expectedVersion == 2)
    }

    @Test("409 Conflict surfaces conflict state and NEVER retries with expectedVersion dropped")
    func conflictSurfacesStateWithoutDroppingExpectedVersion() async throws {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        // Advance the server secret to v3 before the editor attempts to write against v2.
        _ = try await env.secrets.putSecret(
            project: "platform",
            environment: "prod",
            name: "db_password",
            input: PutSecretInput(
                path: SecretPath("/services/auth"),
                value: SecretValue(utf8: "ci-concurrent-write-v3"),
                contentType: "text/plain",
                notes: "Written by CI",
                expectedVersion: 2
            )
        )

        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = SecretEditorViewModel(
            mode: .edit(existing: makeExistingMetadata(version: 2)),
            project: "platform",
            environment: "prod",
            dependencies: dependencies,
            appContext: appContext
        )
        viewModel.valueText = "my-local-pending-value"

        let saved = await viewModel.save()

        #expect(saved == nil)
        let conflict = try #require(viewModel.conflictState)
        #expect(conflict.expectedVersion == 2)
        #expect(conflict.resolvedServerVersion == 3)
        #expect(conflict.latestServerMetadata?.version == 3)
        #expect(conflict.latestServerMetadata?.notes == "Written by CI")

        let putCalls = await spySecrets.putCalls
        #expect(putCalls.count == 1)
        #expect(putCalls.allSatisfy { $0.expectedVersion != nil })
        #expect(putCalls.first?.expectedVersion == 2)

        // Reviewing and reloading updates expectedVersion to v3 without doing an automatic overwrite.
        viewModel.reviewAndReloadServerVersion()
        #expect(viewModel.conflictState == nil)
        #expect(viewModel.expectedVersion == 3)
        #expect(viewModel.valueText == "my-local-pending-value")

        let putCallsAfterReload = await spySecrets.putCalls
        #expect(putCallsAfterReload.count == 1)
    }

    @Test("Offline write is refused with zero repository writes")
    func offlineWriteRefusedWithZeroWrites() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults, isOffline: true)

        let viewModel = SecretEditorViewModel(
            mode: .create(initialPath: SecretPath("/services/auth")),
            project: "platform",
            environment: "prod",
            dependencies: dependencies,
            appContext: appContext
        )
        viewModel.name = "OFFLINE_SECRET"
        viewModel.valueText = "must-not-write"

        #expect(!viewModel.canSave)
        let saved = await viewModel.save()

        #expect(saved == nil)
        #expect(viewModel.errorMessage == BovedaError.offlineReadOnly.localizedDescription)
        let putCalls = await spySecrets.putCalls
        #expect(putCalls.isEmpty)
    }

    @Test("Base64 encoding mode validates input and writes exact binary byte count")
    func base64EncodingValidationAndSave() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = SecretEditorViewModel(
            mode: .create(initialPath: SecretPath("/services/auth")),
            project: "platform",
            environment: "prod",
            dependencies: dependencies,
            appContext: appContext
        )
        viewModel.name = "BINARY_KEY"
        viewModel.encoding = .base64
        viewModel.valueText = "!!!not-base64!!!"
        #expect(viewModel.draftByteCount == nil)
        #expect(!viewModel.canSave)

        viewModel.valueText = Data([0x01, 0xFF, 0xFE, 0x42]).base64EncodedString()
        #expect(viewModel.draftByteCount == 4)
        #expect(viewModel.canSave)

        let saved = await viewModel.save()
        #expect(saved?.byteLength == 4)
        let putCalls = await spySecrets.putCalls
        #expect(putCalls.count == 1)
        #expect(putCalls.first?.byteCount == 4)
    }
}

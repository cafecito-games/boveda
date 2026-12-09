// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureBrowse
import FeatureShared
import Foundation
import SwiftUI
import Testing

@Suite("SecretDetailViewModel")
struct SecretDetailViewModelTests {
    private func makeUTF8Metadata() -> SecretMetadata {
        SecretMetadata(
            project: "platform",
            environment: "prod",
            path: SecretPath("/services/auth"),
            name: "db_password",
            version: 2,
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

    private func makeBinaryMetadata() -> SecretMetadata {
        SecretMetadata(
            project: "platform",
            environment: "prod",
            path: SecretPath("/services/auth"),
            name: "tls_ticket_key",
            version: 1,
            contentType: "application/octet-stream",
            notes: "Binary TLS session ticket key",
            byteLength: 8,
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            createdAt: Date(timeIntervalSince1970: 1_768_478_400),
            updatedAt: Date(timeIntervalSince1970: 1_768_478_400),
            createdBy: "boveda-ios-iphone",
            updatedBy: "boveda-ios-iphone"
        )
    }

    @Test("Starts masked by default without fetching plaintext")
    func maskedByDefault() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let spySecrets = SpyingSecretsRepository(backing: env.secrets)
        let dependencies = FeatureBrowseTestFactory.makeDependencies(
            environment: env,
            secretsOverride: spySecrets
        )
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = SecretDetailViewModel(
            metadata: makeUTF8Metadata(),
            dependencies: dependencies,
            appContext: appContext
        )

        #expect(!viewModel.isRevealed)
        #expect(viewModel.revealedValue == nil)
        #expect(viewModel.revealedUTF8Text == nil)
        let getCount = await spySecrets.getSecretCount
        #expect(getCount == 0)
    }

    @Test("Biometric reveal authenticates, fetches secret, and clears on background or inactive scenePhase")
    func biometricRevealAndScenePhaseClearing() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let dependencies = FeatureBrowseTestFactory.makeDependencies(environment: env)
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = SecretDetailViewModel(
            metadata: makeUTF8Metadata(),
            dependencies: dependencies,
            appContext: appContext,
            autoHideDurationSeconds: 30
        )

        await viewModel.reveal()

        #expect(viewModel.isRevealed)
        #expect(!viewModel.isBinaryValue)
        #expect(viewModel.revealedUTF8Text == "demo-secret-value-v2")
        #expect(viewModel.remainingAutoHideSeconds == 30)
        let reasons = await env.biometricGate.recordedReasons
        #expect(reasons.count == 1)

        viewModel.handleScenePhaseChange(.inactive)
        #expect(!viewModel.isRevealed)
        #expect(viewModel.revealedValue == nil)
        #expect(viewModel.revealedUTF8Text == nil)
        #expect(viewModel.remainingAutoHideSeconds == 0)

        await viewModel.reveal()
        #expect(viewModel.isRevealed)
        viewModel.handleScenePhaseChange(.background)
        #expect(!viewModel.isRevealed)
        #expect(viewModel.revealedValue == nil)
    }

    @Test("Failed biometric check prevents fetching or revealing the secret value")
    func failedBiometricsKeepsMasked() async {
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

        let viewModel = SecretDetailViewModel(
            metadata: makeUTF8Metadata(),
            dependencies: dependencies,
            appContext: appContext
        )

        await viewModel.reveal()

        #expect(!viewModel.isRevealed)
        #expect(viewModel.revealedValue == nil)
        #expect(viewModel.errorMessage != nil)
        let getCount = await spySecrets.getSecretCount
        #expect(getCount == 0)
    }

    @Test("Copying revealed secret uses expiring local-only clipboard service")
    func expiringClipboardCopy() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let dependencies = FeatureBrowseTestFactory.makeDependencies(environment: env)
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = SecretDetailViewModel(
            metadata: makeUTF8Metadata(),
            dependencies: dependencies,
            appContext: appContext,
            clipboardExpirationSeconds: 60
        )

        await viewModel.reveal()
        await viewModel.copyRevealedValue()

        let copies = await env.clipboard.sensitiveCopies
        #expect(copies.count == 1)
        #expect(copies.first?.expiresAfter == 60)
        #expect(copies.first?.value == SecretValue(utf8: "demo-secret-value-v2"))
        #expect(viewModel.copyConfirmationMessage == "Copied · clears in 60s · this device only")
        viewModel.clearRevealedValue()
    }

    @Test("Binary base64 secret flags isBinaryValue, hides raw text, and exposes exact byte count")
    func binaryBase64SecretDisplay() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let dependencies = FeatureBrowseTestFactory.makeDependencies(environment: env)
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = SecretDetailViewModel(
            metadata: makeBinaryMetadata(),
            dependencies: dependencies,
            appContext: appContext
        )

        await viewModel.reveal()

        #expect(viewModel.isRevealed)
        #expect(viewModel.isBinaryValue)
        #expect(viewModel.revealedUTF8Text == nil)
        #expect(viewModel.displayedByteCount == 8)
        viewModel.clearRevealedValue()
    }

    @Test("Policy denial on reveal preserves exact reason string")
    func policyDenialPreservesReason() async {
        let (defaults, suiteName) = FeatureBrowseTestFactory.makeEphemeralUserDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let env = BovedaFakeEnvironment.seeded()
        let reason = "identity is denied read on /services/auth/**"
        await env.secrets.setNextError(.forbidden(reason: reason))
        let dependencies = FeatureBrowseTestFactory.makeDependencies(environment: env)
        let appContext = AppContext(userDefaults: defaults)

        let viewModel = SecretDetailViewModel(
            metadata: makeUTF8Metadata(),
            dependencies: dependencies,
            appContext: appContext
        )

        await viewModel.reveal()

        #expect(!viewModel.isRevealed)
        #expect(viewModel.policyDeniedReason == reason)
    }
}

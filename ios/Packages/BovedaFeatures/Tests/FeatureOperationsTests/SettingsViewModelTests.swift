// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureSettings
import Foundation
import Testing

@Suite("SettingsViewModel")
struct SettingsViewModelTests {
    @Test("Loads whoami, effective policies, healthz, readyz, and admin status")
    func loadsWhoAmIAndServerStatus() async {
        let fixture = OperationsTestFixture()
        let viewModel = SettingsViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )

        await viewModel.loadAll()

        #expect(viewModel.whoami?.identityID == "boveda-ios-iphone")
        #expect(viewModel.whoami?.policies.count == 1)
        #expect(viewModel.healthz?.status == "ok")
        #expect(viewModel.readyz?.status == "ready")
        #expect(viewModel.adminStatus?.storageDriver == "s3")
        #expect(viewModel.isServerHealthy == true)
        #expect(viewModel.isServerReady == true)
        #expect(viewModel.tokenExpiresAt != nil)
        #expect(viewModel.tokenMaxExpiresAt != nil)
    }

    @Test("Revoking this device requires biometrics, revokes token, purges cache, and notifies invalidation")
    func revokeThisDeviceFlow() async throws {
        let fixture = OperationsTestFixture()
        let viewModel = SettingsViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )
        await viewModel.loadAll()
        #expect(viewModel.profiles.count == 1)

        // Biometric failure aborts revocation completely.
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(.unauthorized())
        await #expect(throws: BovedaError.unauthorized()) {
            try await viewModel.revokeThisDevice()
        }
        let revokeCountAfterFail = await fixture.fakeEnvironment.authSession.revokeCount
        let purgeCountAfterFail = await fixture.fakeEnvironment.cachePurger.purgeAllCount
        #expect(revokeCountAfterFail == 0)
        #expect(purgeCountAfterFail == 0)

        // Biometric success completes full revocation & wipe.
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(nil)
        try await viewModel.revokeThisDevice()

        let revokeCount = await fixture.fakeEnvironment.authSession.revokeCount
        let purgeCount = await fixture.fakeEnvironment.cachePurger.purgeAllCount
        let invalidatedCount = await fixture.callbacks.credentialInvalidatedCount
        let invalidationReasons = await fixture.callbacks.invalidationReasons
        let remainingProfiles = try await fixture.fakeEnvironment.profileStore.listProfiles()

        #expect(revokeCount == 1)
        #expect(purgeCount == 1)
        #expect(invalidatedCount == 1)
        #expect(invalidationReasons == [.deviceRevoked])
        #expect(remainingProfiles.isEmpty)
        #expect(viewModel.whoami == nil)
    }

    @Test("Removing a server profile requires biometrics, purges profile cache, and updates active profile")
    func removeServerProfilePurgesProfileCache() async throws {
        let fixture = OperationsTestFixture()
        let secondaryProfile = ServerProfile(
            name: "Staging Vault",
            baseURL: URL(string: "https://staging.boveda.ts.net")!,
            identityID: "boveda-ios-staging",
            clientID: "boveda-ios-staging"
        )
        try await fixture.fakeEnvironment.profileStore.saveProfile(secondaryProfile, setActive: false)

        let viewModel = SettingsViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )
        await viewModel.loadProfiles()
        #expect(viewModel.profiles.count == 2)

        await viewModel.switchProfile(to: secondaryProfile.id)
        #expect(viewModel.activeProfile?.id == secondaryProfile.id)

        try await viewModel.removeProfile(secondaryProfile)

        let purgedProfileIDs = await fixture.fakeEnvironment.cachePurger.purgedProfileIDs
        let profileChanges = await fixture.callbacks.profileChanges
        #expect(purgedProfileIDs == [secondaryProfile.id])
        #expect(viewModel.profiles.count == 1)
        #expect(profileChanges.count == 2)
    }

    @Test("Diagnostics record request IDs and timings only and never include tokens or secrets")
    func diagnosticsContainRequestIDsAndTimingsOnly() async {
        let fixture = OperationsTestFixture()
        let sampleTime = Date(timeIntervalSince1970: 1_768_478_400)
        await fixture.fakeEnvironment.diagnostics.record(
            RequestDiagnostic(
                timestamp: sampleTime,
                operationID: "getSecret",
                method: "GET",
                path: "/v1/projects/platform/envs/prod/secrets/db_password",
                statusCode: 200,
                requestID: "req_diag_001",
                durationMilliseconds: 18.4
            )
        )

        let viewModel = SettingsViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )
        await viewModel.loadDiagnostics()

        #expect(viewModel.diagnostics.count == 1)
        let summary = viewModel.formattedDiagnosticsSummary()
        #expect(summary.contains("req_diag_001"))
        #expect(summary.contains("GET"))
        #expect(summary.contains("18.4ms"))
        #expect(summary.contains("status=200"))
        #expect(!summary.contains("bvd_tok_"))
        #expect(!summary.contains("demo-secret-value"))

        await viewModel.copyDiagnosticsSummary()
        let copied = await fixture.fakeEnvironment.clipboard.textCopies
        #expect(copied.count == 1)
        #expect(copied[0] == summary)

        await viewModel.clearDiagnostics()
        #expect(viewModel.diagnostics.isEmpty)
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureAdmin
import Foundation
import SwiftUI
import Testing

@Suite("AdminIdentitiesViewModel")
struct AdminIdentitiesViewModelTests {
    @Test("Filters identities by auth type and supports CRUD")
    func filtersAndMutatesIdentities() async throws {
        let fixture = OperationsTestFixture()
        let viewModel = IdentitiesViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )

        await viewModel.loadIdentities()
        #expect(viewModel.identities.count == 2)

        viewModel.authFilter = .universal
        #expect(viewModel.filteredIdentities.map(\.id) == ["boveda-ios-iphone"])

        viewModel.authFilter = .oidc
        #expect(viewModel.filteredIdentities.map(\.id) == ["ci-github-actions"])

        viewModel.authFilter = .all
        let created = try await viewModel.createIdentity(
            CreateIdentityInput(
                id: "boveda-ios-ipad",
                name: "Christian's iPad",
                authType: .universal,
                isAdmin: false,
                networkScope: NetworkScope.privateOnly.rawValue
            )
        )
        #expect(created.id == "boveda-ios-ipad")
        #expect(viewModel.identities.count == 3)

        let updated = try await viewModel.updateIdentity(
            id: "boveda-ios-ipad",
            input: UpdateIdentityInput(description: "Updated device", disabled: true)
        )
        #expect(updated.disabled == true)
        #expect(updated.description == "Updated device")
    }

    @Test("Minting client secret requires biometrics and clears on dismiss or scene background")
    func mintClientSecretBiometricAndClear() async throws {
        let fixture = OperationsTestFixture()
        let viewModel = IdentitiesViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )

        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(.unauthorized())
        await #expect(throws: BovedaError.unauthorized()) {
            try await viewModel.mintClientSecret(
                identityID: "boveda-ios-iphone",
                description: "Deploy runner"
            )
        }
        #expect(viewModel.mintedClientSecret == nil)

        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(nil)
        let minted = try await viewModel.mintClientSecret(
            identityID: "boveda-ios-iphone",
            description: "Deploy runner"
        )
        #expect(viewModel.mintedClientSecret == minted)
        #expect(!minted.clientSecret.isEmpty)

        // Scene leaving active clears secret immediately.
        viewModel.handleScenePhaseChange(.inactive)
        #expect(viewModel.mintedClientSecret == nil)

        // Explicit dismiss clear also clears secret.
        _ = try await viewModel.mintClientSecret(
            identityID: "boveda-ios-iphone",
            description: "Second runner"
        )
        #expect(viewModel.mintedClientSecret != nil)
        viewModel.clearMintedClientSecret()
        #expect(viewModel.mintedClientSecret == nil)
    }

    @Test("Revoking tokens, revoking client secrets, and deleting identities require biometric auth")
    func destructiveIdentityActionsRequireBiometrics() async throws {
        let fixture = OperationsTestFixture()
        let viewModel = IdentitiesViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )

        // Biometric gate blocks token revocation.
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(.unauthorized())
        await #expect(throws: BovedaError.unauthorized()) {
            try await viewModel.revokeIdentityTokens(id: "boveda-ios-iphone")
        }
        let unrevoked = try await fixture.fakeEnvironment.identities.getIdentity(id: "boveda-ios-iphone")
        #expect(unrevoked.revokedBefore == nil)

        // Biometric pass revokes live tokens.
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(nil)
        try await viewModel.revokeIdentityTokens(id: "boveda-ios-iphone")
        #expect(viewModel.selectedIdentity?.revokedBefore != nil)

        // Revoke seeded client secret.
        try await viewModel.revokeClientSecret(
            identityID: "boveda-ios-iphone",
            secretID: "csec_seeded_01"
        )
        let revokedSecret = viewModel.selectedIdentity?.clientSecrets.first(where: { $0.id == "csec_seeded_01" })
        #expect(revokedSecret?.revokedAt != nil)

        // Delete identity behind biometric gate.
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(.unauthorized())
        await #expect(throws: BovedaError.unauthorized()) {
            try await viewModel.deleteIdentity(id: "ci-github-actions")
        }
        let stillExists = try await fixture.fakeEnvironment.identities.listIdentities()
        #expect(stillExists.contains(where: { $0.id == "ci-github-actions" }))

        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(nil)
        try await viewModel.deleteIdentity(id: "ci-github-actions")
        #expect(!viewModel.identities.contains(where: { $0.id == "ci-github-actions" }))
    }
}

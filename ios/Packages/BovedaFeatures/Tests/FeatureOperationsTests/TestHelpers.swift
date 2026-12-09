// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureShared
import Foundation

struct StubEnrollmentService: EnrollmentServicing {
    func verify(payload: EnrollmentPayload) async throws -> EnrollmentVerification {
        EnrollmentVerification(
            health: ServerHealth(status: "ok", listener: "workload", version: "1.0.0-test"),
            whoami: WhoAmI(
                identityID: payload.identityID,
                identityName: payload.name,
                authType: .universal,
                authMethod: "universal",
                isAdmin: true,
                networkScope: NetworkScope.any.rawValue,
                listener: "admin"
            )
        )
    }

    func completeEnrollment(payload: EnrollmentPayload) async throws -> ServerProfile {
        ServerProfile(
            name: payload.name,
            baseURL: payload.baseURL,
            identityID: payload.identityID,
            clientID: payload.clientID
        )
    }
}

actor CallbackRecorder {
    private(set) var credentialInvalidatedCount = 0
    private(set) var invalidationReasons: [CredentialInvalidationReason] = []
    private(set) var profileChanges: [UUID?] = []

    func recordCredentialInvalidated(_ reason: CredentialInvalidationReason) {
        credentialInvalidatedCount += 1
        invalidationReasons.append(reason)
    }

    func recordProfileChange(_ profileID: UUID?) {
        profileChanges.append(profileID)
    }
}

struct OperationsTestFixture {
    let fakeEnvironment: BovedaFakeEnvironment
    let dependencies: BovedaDependencies
    let appContext: AppContext
    let callbacks: CallbackRecorder

    init(
        fakeEnvironment: BovedaFakeEnvironment = BovedaFakeEnvironment.seeded(),
        referenceDate: Date = Date(timeIntervalSince1970: 1_768_478_400)
    ) {
        self.fakeEnvironment = fakeEnvironment
        let recorder = CallbackRecorder()
        self.callbacks = recorder
        let suiteName = "games.cafecito.boveda.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName) ?? .standard
        self.appContext = AppContext(userDefaults: defaults)
        self.dependencies = BovedaDependencies(
            secrets: fakeEnvironment.secrets,
            folders: fakeEnvironment.folders,
            projects: fakeEnvironment.projects,
            identities: fakeEnvironment.identities,
            audit: fakeEnvironment.audit,
            policy: fakeEnvironment.policy,
            status: fakeEnvironment.serverStatus,
            backup: fakeEnvironment.backup,
            authSession: fakeEnvironment.authSession,
            biometricGate: fakeEnvironment.biometricGate,
            clipboard: fakeEnvironment.clipboard,
            diagnostics: fakeEnvironment.diagnostics,
            profiles: fakeEnvironment.profileStore,
            cachePurger: fakeEnvironment.cachePurger,
            enrollmentService: StubEnrollmentService(),
            onCredentialInvalidated: { reason in
                await recorder.recordCredentialInvalidated(reason)
            },
            onProfileChanged: { profileID in
                await recorder.recordProfileChange(profileID)
            }
        )
        _ = referenceDate
    }
}

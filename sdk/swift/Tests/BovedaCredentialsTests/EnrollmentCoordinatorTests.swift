// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaCredentials
import BovedaTestSupport
import Foundation
import Testing

@Suite("EnrollmentCoordinatorTests")
struct EnrollmentCoordinatorTests {
    @Test("Enrolls device from valid v1 QR payload after healthz, login, and whoami")
    func validQREnrollmentFlow() async throws {
        let profileID = UUID()
        let profileStore = InMemoryServerProfileStore()
        let credentialStore = InMemoryCredentialStore()
        let statusRepo = InMemoryServerStatusRepository()
        let authAPI = FakeAuthAPI()

        let coordinator = EnrollmentCoordinator(
            profileStore: profileStore,
            credentialStore: credentialStore,
            makeStatusRepository: { _ in statusRepo },
            makeAuthAPI: { _ in authAPI },
            now: { Date(timeIntervalSince1970: 1_700_000_000) },
            makeProfileID: { profileID }
        )

        let qrJSON = """
        {
          "v": 1,
          "url": "https://boveda.example.ts.net",
          "identity_id": "id_device_1",
          "client_id": "cid_device_1",
          "client_secret": "bvd_cs_one_time_secret",
          "name": "boveda-ios-iphone"
        }
        """

        let result = try await coordinator.enroll(from: qrJSON)

        #expect(result.profile.id == profileID)
        #expect(result.profile.name == "boveda-ios-iphone")
        #expect(result.profile.baseURL == URL(string: "https://boveda.example.ts.net")!)
        #expect(result.profile.identityID == "id_device_1")
        #expect(result.profile.clientID == "cid_device_1")
        #expect(result.health.status == "ok")
        #expect(await authAPI.universalLoginCount == 1)
        #expect(await authAPI.whoamiCount == 1)
        #expect(try await profileStore.activeProfile() == result.profile)
        #expect(await credentialStore.storedSecret(forProfileID: profileID) == ClientSecret("bvd_cs_one_time_secret"))
    }

    @Test(
        "Rejects invalid version, malformed URL, and missing fields without persisting anything",
        arguments: [
            #"{"v":2,"url":"https://boveda.example.ts.net","#
                + #""identity_id":"id","client_id":"cid","client_secret":"sec","name":"dev"}"#,
            #"{"v":1,"url":"ftp://boveda.example.ts.net","#
                + #""identity_id":"id","client_id":"cid","client_secret":"sec","name":"dev"}"#,
            #"{"v":1,"url":"not a url","#
                + #""identity_id":"id","client_id":"cid","client_secret":"sec","name":"dev"}"#,
            #"{"v":1,"url":"https://boveda.example.ts.net","#
                + #""identity_id":"","client_id":"cid","client_secret":"sec","name":"dev"}"#,
            "not json at all",
        ]
    )
    func rejectsInvalidQRPayloads(invalidJSON: String) async throws {
        let profileStore = InMemoryServerProfileStore()
        let credentialStore = InMemoryCredentialStore()
        let statusRepo = InMemoryServerStatusRepository()
        let authAPI = FakeAuthAPI()

        let coordinator = EnrollmentCoordinator(
            profileStore: profileStore,
            credentialStore: credentialStore,
            makeStatusRepository: { _ in statusRepo },
            makeAuthAPI: { _ in authAPI }
        )

        do {
            _ = try await coordinator.enroll(from: invalidJSON)
            Issue.record("Expected invalidInput error for malformed QR payload.")
        } catch let error as BovedaError {
            if case .invalidInput = error {
                // Expected.
            } else {
                Issue.record("Unexpected BovedaError: \(error)")
            }
        }

        #expect(try await profileStore.listProfiles().isEmpty)
        #expect(await credentialStore.saveCount == 0)
        #expect(await authAPI.universalLoginCount == 0)
    }

    @Test("Aborts without persisting credentials when healthz or initial login fails")
    func abortsOnHealthzOrLoginFailure() async throws {
        let profileStore = InMemoryServerProfileStore()
        let credentialStore = InMemoryCredentialStore()
        let statusRepo = InMemoryServerStatusRepository()
        await statusRepo.setNextError(.networkUnavailable)
        let authAPI = FakeAuthAPI()

        let coordinator = EnrollmentCoordinator(
            profileStore: profileStore,
            credentialStore: credentialStore,
            makeStatusRepository: { _ in statusRepo },
            makeAuthAPI: { _ in authAPI }
        )

        let qrJSON = """
        {
          "v": 1,
          "url": "https://boveda.example.ts.net",
          "identity_id": "id_device_1",
          "client_id": "cid_device_1",
          "client_secret": "bvd_cs_one_time_secret",
          "name": "boveda-ios-iphone"
        }
        """

        await #expect(throws: BovedaError.networkUnavailable) {
            _ = try await coordinator.enroll(from: qrJSON)
        }
        #expect(try await profileStore.listProfiles().isEmpty)
        #expect(await credentialStore.saveCount == 0)

        // Now allow healthz to succeed, but fail login with unauthorized + server detail.
        let detail = "unauthorized: invalid client credentials"
        await authAPI.setLoginHandler { _, _ in
            throw BovedaError.unauthorized(detail: detail)
        }
        await #expect(throws: BovedaError.unauthorized(detail: detail)) {
            _ = try await coordinator.enroll(from: qrJSON)
        }
        #expect(try await profileStore.listProfiles().isEmpty)
        #expect(await credentialStore.saveCount == 0)
        #expect(await authAPI.universalLoginCount == 1)

        // Fail login with 403 network_scope denial: fails on first call with exact server reason.
        let forbiddenReason = "forbidden: identity is restricted to private listener (network_scope=private_only)"
        await authAPI.setLoginHandler { _, _ in
            throw BovedaError.forbidden(reason: forbiddenReason)
        }
        await #expect(throws: BovedaError.forbidden(reason: forbiddenReason)) {
            _ = try await coordinator.enroll(from: qrJSON)
        }
        #expect(try await profileStore.listProfiles().isEmpty)
        #expect(await credentialStore.saveCount == 0)
        #expect(await authAPI.universalLoginCount == 2)
    }
}

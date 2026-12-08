// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureEnrollment
import FeatureShared
import Foundation
import Testing

@Suite("EnrollmentViewModel")
struct EnrollmentViewModelTests {
    private static let validPayloadJSON = """
    {
      "v": 1,
      "url": "https://boveda.example.ts.net",
      "identity_id": "boveda-ios-iphone",
      "client_id": "boveda-ios-iphone",
      "client_secret": "bvd_cs_secret_test_value",
      "name": "boveda-ios-christians-iphone"
    }
    """

    @Test("Valid QR JSON payload verifies health + whoami and transitions to confirm step")
    func validPayloadTransitionsToConfirm() async {
        let service = FakeEnrollmentService()
        let viewModel = EnrollmentViewModel(enrollmentService: service)

        await viewModel.submitRawPayload(Self.validPayloadJSON)

        #expect(viewModel.errorMessage == nil)
        #expect(viewModel.policyDeniedReason == nil)
        #expect(viewModel.rawPayloadInput.isEmpty)
        #expect(viewModel.hasPendingPayload)
        #expect(viewModel.pendingServerURLString == "https://boveda.example.ts.net")
        #expect(viewModel.pendingIdentityName == "boveda-ios-christians-iphone")

        if case .confirm(let verification) = viewModel.step {
            #expect(verification.health.status == "ok")
            #expect(verification.whoami.identityID == "boveda-ios-iphone")
            #expect(!verification.whoami.policies.isEmpty)
        } else {
            Issue.record("Expected confirm step after verifying valid enrollment payload.")
        }

        let verifyCount = await service.verifyCalls.count
        #expect(verifyCount == 1)
    }

    @Test("Invalid QR JSON payload reports error and never calls enrollment verification")
    func invalidPayloadRejectedBeforeNetworkCall() async {
        let service = FakeEnrollmentService()
        let viewModel = EnrollmentViewModel(enrollmentService: service)

        await viewModel.submitRawPayload("{not-valid-json")

        #expect(viewModel.step == .welcome)
        #expect(viewModel.errorMessage != nil)
        #expect(!viewModel.hasPendingPayload)
        #expect(viewModel.rawPayloadInput.isEmpty)

        let verifyCount = await service.verifyCalls.count
        #expect(verifyCount == 0)
    }

    @Test("Completing enrollment stores profile and immediately discards raw payload from memory")
    func completeEnrollmentDiscardsPayload() async {
        let service = FakeEnrollmentService()
        let viewModel = EnrollmentViewModel(enrollmentService: service)

        await viewModel.submitRawPayload(Self.validPayloadJSON)
        #expect(viewModel.hasPendingPayload)

        let profile = await viewModel.confirmAndStore()

        #expect(profile != nil)
        #expect(profile?.name == "boveda-ios-christians-iphone")
        #expect(profile?.baseURL.absoluteString == "https://boveda.example.ts.net")
        #expect(!viewModel.hasPendingPayload)
        #expect(viewModel.rawPayloadInput.isEmpty)
        #expect(viewModel.pendingServerURLString == nil)
        #expect(viewModel.enrolledProfile == profile)

        let completeCount = await service.completeCalls.count
        #expect(completeCount == 1)
    }

    @Test("Discarding pending payload wipes in-memory credential and returns to welcome")
    func discardPendingPayloadClearsMemory() async {
        let service = FakeEnrollmentService()
        let viewModel = EnrollmentViewModel(enrollmentService: service)

        await viewModel.submitRawPayload(Self.validPayloadJSON)
        #expect(viewModel.hasPendingPayload)

        viewModel.discardPendingPayload()

        #expect(!viewModel.hasPendingPayload)
        #expect(viewModel.rawPayloadInput.isEmpty)
        #expect(viewModel.step == .welcome)
    }

    @Test("Policy denial during enrollment verification surfaces exact reason string")
    func policyDenialSurfacesReason() async {
        let service = FakeEnrollmentService()
        let reason = "identity is restricted to private listener (network_scope=private_only)"
        await service.setVerifyError(.forbidden(reason: reason))

        let viewModel = EnrollmentViewModel(enrollmentService: service)
        await viewModel.submitRawPayload(Self.validPayloadJSON)

        #expect(viewModel.policyDeniedReason == reason)
        #expect(!viewModel.hasPendingPayload)
        #expect(viewModel.step == .welcome)
    }

    @Test("Re-enrollment mode exposes re-enrollment banner flag and message")
    func reEnrollmentFlagExposed() {
        let service = FakeEnrollmentService()
        let viewModel = EnrollmentViewModel(
            enrollmentService: service,
            isReEnrollment: true,
            reEnrollmentMessage: "Face ID enrollment changed."
        )

        #expect(viewModel.isReEnrollment)
        #expect(viewModel.reEnrollmentBannerMessage == "Face ID enrollment changed.")
    }
}

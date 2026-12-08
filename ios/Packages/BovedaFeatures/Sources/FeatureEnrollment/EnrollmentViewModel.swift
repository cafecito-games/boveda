// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation

/// Navigation step in the first-run or re-enrollment flow.
public enum EnrollmentStep: Equatable, Sendable {
    case welcome
    case scan
    case confirm(EnrollmentVerification)
}

/// View model managing QR/JSON enrollment payload verification, confirmation, and secure credential storage.
///
/// The raw `EnrollmentPayload` carrying the `ClientSecret` is held only in memory during confirmation
/// and discarded immediately once stored or cancelled.
@Observable
public final class EnrollmentViewModel {
    private let enrollmentService: any EnrollmentServicing
    private var pendingPayload: EnrollmentPayload?

    public var step: EnrollmentStep
    public var rawPayloadInput: String
    public var isShowingPasteSheet: Bool
    public var isVerifying: Bool
    public var isCompleting: Bool
    public var errorMessage: String?
    public var policyDeniedReason: String?
    public var isReEnrollment: Bool
    public var reEnrollmentBannerMessage: String

    public private(set) var pendingServerURLString: String?
    public private(set) var pendingServerHost: String?
    public private(set) var pendingIdentityName: String?
    public private(set) var pendingIdentityID: String?
    public private(set) var enrolledProfile: ServerProfile?

    public init(
        enrollmentService: any EnrollmentServicing,
        isReEnrollment: Bool = false,
        reEnrollmentMessage: String? = nil
    ) {
        self.enrollmentService = enrollmentService
        self.step = .welcome
        self.rawPayloadInput = ""
        self.isShowingPasteSheet = false
        self.isVerifying = false
        self.isCompleting = false
        self.isReEnrollment = isReEnrollment
        self.reEnrollmentBannerMessage = reEnrollmentMessage
            ?? "Your device credentials are no longer valid. Scan a new enrollment code to reconnect this device."
    }

    /// Indicates whether a decoded payload is currently held in memory awaiting confirmation.
    public var hasPendingPayload: Bool {
        pendingPayload != nil
    }

    public func openScanner() {
        clearErrors()
        step = .scan
    }

    public func returnToWelcome() {
        clearErrors()
        step = .welcome
    }

    public func openPasteSheet() {
        clearErrors()
        isShowingPasteSheet = true
    }

    public func closePasteSheet() {
        isShowingPasteSheet = false
        rawPayloadInput = ""
    }

    /// Handles a QR string scanned by the camera, ignoring duplicate scans while verification is active.
    public func handleScannedCode(_ rawJSON: String) async {
        guard !isVerifying, !isCompleting else {
            return
        }
        await submitRawPayload(rawJSON)
    }

    /// Decodes a raw JSON enrollment payload, clears the raw input buffer, and verifies server reachability.
    public func submitRawPayload(_ rawJSON: String) async {
        clearErrors()
        let trimmed = rawJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        rawPayloadInput = ""
        isShowingPasteSheet = false

        guard !trimmed.isEmpty else {
            errorMessage = "Paste a valid enrollment JSON payload to continue."
            return
        }

        let payload: EnrollmentPayload
        do {
            payload = try EnrollmentPayload.decode(from: trimmed)
        } catch let error as BovedaError {
            errorMessage = error.localizedDescription
            return
        } catch {
            errorMessage = error.localizedDescription
            return
        }

        await verify(payload: payload)
    }

    /// Verifies `/v1/healthz` and performs initial authentication + `/v1/auth/whoami` before persisting credentials.
    public func verify(payload: EnrollmentPayload) async {
        isVerifying = true
        clearErrors()
        defer { isVerifying = false }

        do {
            let verification = try await enrollmentService.verify(payload: payload)
            pendingPayload = payload
            pendingServerURLString = payload.baseURL.absoluteString
            pendingServerHost = payload.baseURL.host ?? payload.baseURL.absoluteString
            pendingIdentityName = payload.name
            pendingIdentityID = payload.identityID
            step = .confirm(verification)
        } catch let error as BovedaError {
            clearPendingPayload()
            applyError(error)
        } catch {
            clearPendingPayload()
            errorMessage = error.localizedDescription
        }
    }

    /// Persists the verified profile and Keychain credential, then immediately discards the raw payload from memory.
    @discardableResult
    public func confirmAndStore() async -> ServerProfile? {
        guard let payload = pendingPayload, !isCompleting else {
            return nil
        }

        isCompleting = true
        clearErrors()
        defer { isCompleting = false }

        do {
            let profile = try await enrollmentService.completeEnrollment(payload: payload)
            clearPendingPayload()
            enrolledProfile = profile
            return profile
        } catch let error as BovedaError {
            applyError(error)
            return nil
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Discards any in-memory enrollment payload and returns to the welcome screen.
    public func discardPendingPayload() {
        clearPendingPayload()
        clearErrors()
        step = .welcome
    }

    private func clearPendingPayload() {
        pendingPayload = nil
        rawPayloadInput = ""
        pendingServerURLString = nil
        pendingServerHost = nil
        pendingIdentityName = nil
        pendingIdentityID = nil
    }

    private func clearErrors() {
        errorMessage = nil
        policyDeniedReason = nil
    }

    private func applyError(_ error: BovedaError) {
        switch error {
        case .forbidden(let reason):
            policyDeniedReason = reason
        default:
            errorMessage = error.localizedDescription
        }
    }
}

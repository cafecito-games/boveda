// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import CryptoKit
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
    private var blockedScannedPayloadDigest: Data?

    public var step: EnrollmentStep
    public var rawPayloadInput: String
    public var isShowingPasteSheet: Bool
    public var isVerifying: Bool
    public var isCompleting: Bool
    public var errorMessage: String?
    public var policyDeniedReason: String?
    public var isReEnrollment: Bool
    public var reEnrollmentReason: CredentialInvalidationReason?
    public var reEnrollmentBannerTitle: String
    public var reEnrollmentBannerMessage: String

    public private(set) var hasBlockedScan = false
    public private(set) var pendingServerURLString: String?
    public private(set) var pendingServerHost: String?
    public private(set) var pendingIdentityName: String?
    public private(set) var pendingIdentityID: String?
    public private(set) var enrolledProfile: ServerProfile?

    public init(
        enrollmentService: any EnrollmentServicing,
        isReEnrollment: Bool = false,
        reEnrollmentReason: CredentialInvalidationReason? = nil,
        reEnrollmentMessage: String? = nil
    ) {
        self.enrollmentService = enrollmentService
        self.step = .welcome
        self.rawPayloadInput = ""
        self.isShowingPasteSheet = false
        self.isVerifying = false
        self.isCompleting = false
        self.isReEnrollment = isReEnrollment
        self.reEnrollmentReason = reEnrollmentReason
        self.reEnrollmentBannerTitle = reEnrollmentReason?.bannerTitle ?? "Re-enrollment required"
        self.reEnrollmentBannerMessage = reEnrollmentMessage
            ?? reEnrollmentReason?.userMessage
            ?? "Your device credentials are no longer valid. Scan a new enrollment code to reconnect this device."
    }

    /// Indicates whether a decoded payload is currently held in memory awaiting confirmation.
    public var hasPendingPayload: Bool {
        pendingPayload != nil
    }

    public func openScanner() {
        clearScanBlock()
        clearErrors()
        step = .scan
    }

    public func returnToWelcome() {
        clearScanBlock()
        clearErrors()
        step = .welcome
    }

    /// Clears the failed-scan latch and error banner so the user can explicitly rescan the same QR code.
    public func retryScanning() {
        clearScanBlock()
        clearErrors()
    }

    public func openPasteSheet() {
        clearErrors()
        isShowingPasteSheet = true
    }

    public func closePasteSheet() {
        isShowingPasteSheet = false
        rawPayloadInput = ""
    }

    /// Handles a QR string scanned by the camera, ignoring duplicate frames while verification is
    /// active or after the same QR code already failed.
    public func handleScannedCode(_ rawJSON: String) async {
        guard !isVerifying, !isCompleting else {
            return
        }
        let trimmed = rawJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return
        }
        let digest = Self.payloadDigest(for: trimmed)
        if digest == blockedScannedPayloadDigest {
            return
        }
        await processRawPayload(trimmed, scannedDigest: digest)
    }

    /// Decodes a raw JSON enrollment payload, clears the raw input buffer, and verifies server reachability.
    public func submitRawPayload(_ rawJSON: String) async {
        clearScanBlock()
        let trimmed = rawJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        await processRawPayload(trimmed, scannedDigest: nil)
    }

    /// Verifies `/v1/healthz` and performs initial authentication + `/v1/auth/whoami` before persisting credentials.
    public func verify(payload: EnrollmentPayload) async {
        await verify(payload: payload, scannedDigest: nil)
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
        clearScanBlock()
        clearErrors()
        step = .welcome
    }

    private func processRawPayload(_ trimmed: String, scannedDigest: Data?) async {
        clearErrors()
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
            recordScanBlockIfNeeded(scannedDigest)
            errorMessage = error.localizedDescription
            return
        } catch {
            recordScanBlockIfNeeded(scannedDigest)
            errorMessage = error.localizedDescription
            return
        }

        await verify(payload: payload, scannedDigest: scannedDigest)
    }

    private func verify(payload: EnrollmentPayload, scannedDigest: Data?) async {
        isVerifying = true
        clearErrors()
        defer { isVerifying = false }

        do {
            let verification = try await enrollmentService.verify(payload: payload)
            clearScanBlock()
            pendingPayload = payload
            pendingServerURLString = payload.baseURL.absoluteString
            pendingServerHost = payload.baseURL.host ?? payload.baseURL.absoluteString
            pendingIdentityName = payload.name
            pendingIdentityID = payload.identityID
            step = .confirm(verification)
        } catch let error as BovedaError {
            clearPendingPayload()
            recordScanBlockIfNeeded(scannedDigest)
            applyError(error)
        } catch {
            clearPendingPayload()
            recordScanBlockIfNeeded(scannedDigest)
            errorMessage = error.localizedDescription
        }
    }

    private func recordScanBlockIfNeeded(_ digest: Data?) {
        guard let digest else {
            return
        }
        blockedScannedPayloadDigest = digest
        hasBlockedScan = true
    }

    private func clearScanBlock() {
        blockedScannedPayloadDigest = nil
        hasBlockedScan = false
    }

    private static func payloadDigest(for raw: String) -> Data {
        Data(SHA256.hash(data: Data(raw.utf8)))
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
            policyDeniedReason = reason.isEmpty ? "Access was denied by vault policy." : reason
        default:
            errorMessage = error.localizedDescription
        }
    }
}

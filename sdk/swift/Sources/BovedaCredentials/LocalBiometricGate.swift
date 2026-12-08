// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import LocalAuthentication

/// Low-level `LocalAuthentication` seam allowing deterministic testing of biometric error mapping.
public protocol BiometricContextClient: Sendable {
    func evaluateBiometrics(reason: String) async throws
}

/// Production `BiometricContextClient` backed by a fresh `LAContext` per authentication attempt.
public struct SystemBiometricContextClient: BiometricContextClient, Sendable {
    public init() {}

    public func evaluateBiometrics(reason: String) async throws {
        let context = LAContext()
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &policyError) else {
            if let policyError {
                throw policyError
            }
            throw LAError(.biometryNotAvailable)
        }

        let succeeded = try await context.evaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics,
            localizedReason: reason
        )
        if !succeeded {
            throw LAError(.authenticationFailed)
        }
    }
}

/// Platform biometric gate backed by `LocalAuthentication` (`.deviceOwnerAuthenticationWithBiometrics`).
public struct LocalBiometricGate: BiometricGate, Sendable {
    private let client: any BiometricContextClient

    public init(client: any BiometricContextClient = SystemBiometricContextClient()) {
        self.client = client
    }

    public func authenticate(reason: String) async throws {
        let trimmedReason = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedReason.isEmpty else {
            throw BovedaError.invalidInput(message: "Biometric authentication reason must not be empty.")
        }

        do {
            try await client.evaluateBiometrics(reason: trimmedReason)
        } catch let error as BovedaError {
            throw error
        } catch let error as LAError {
            throw Self.mapLAError(error)
        } catch let error as NSError where error.domain == LAErrorDomain {
            let code = LAError.Code(rawValue: error.code) ?? .authenticationFailed
            throw Self.mapLAErrorCode(code)
        } catch {
            throw BovedaError.forbidden(reason: "Biometric authentication failed.")
        }
    }

    private static func mapLAError(_ error: LAError) -> BovedaError {
        mapLAErrorCode(error.code)
    }

    private static func mapLAErrorCode(_ code: LAError.Code) -> BovedaError {
        switch code {
        case .userCancel, .appCancel, .systemCancel, .userFallback:
            return .forbidden(reason: "Biometric authentication was cancelled.")
        case .biometryLockout:
            return .forbidden(
                reason: "Biometric authentication is locked. Unlock your device with your passcode and try again."
            )
        case .biometryNotEnrolled:
            return .forbidden(reason: "Biometric authentication is not enrolled on this device.")
        case .biometryNotAvailable:
            return .forbidden(reason: "Biometric authentication is not available on this device.")
        case .passcodeNotSet:
            return .forbidden(reason: "A device passcode is required for biometric authentication.")
        case .authenticationFailed:
            return .forbidden(reason: "Biometric authentication failed.")
        default:
            return .forbidden(reason: "Biometric authentication could not be completed.")
        }
    }
}

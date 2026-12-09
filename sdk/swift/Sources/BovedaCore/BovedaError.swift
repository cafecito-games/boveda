// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Specific cause explaining why stored device credentials are no longer usable and require re-enrollment.
public enum CredentialInvalidationReason: Sendable, Equatable, Hashable {
    /// Keychain / Secure Enclave reported that the biometric-bound item was invalidated
    /// (for example after a Face ID or Touch ID enrollment change).
    case biometricInvalidated
    /// No readable credential was found in the device Keychain for the active profile.
    case missingCredential
    /// The server rejected the stored device credentials (for example an expired or revoked client secret
    /// or disabled identity), carrying the server's own error detail when present.
    case serverRejected(detail: String?)
    /// The user explicitly revoked this device and wiped its local credentials.
    case deviceRevoked

    /// Human-readable re-enrollment banner title tailored to the actual invalidation cause.
    public var bannerTitle: String {
        switch self {
        case .biometricInvalidated:
            return "Biometrics changed — re-enrollment required"
        case .missingCredential:
            return "Device credential missing"
        case .serverRejected:
            return "Device credential expired or rejected"
        case .deviceRevoked:
            return "Device revoked"
        }
    }

    /// Human-readable re-enrollment explanation without guessing unrelated causes.
    public var userMessage: String {
        switch self {
        case .biometricInvalidated:
            return "Your stored credential was invalidated by a biometric change on this device. "
                + "Scan a fresh enrollment QR code to reconnect."
        case .missingCredential:
            return "No stored credential was found in the device Keychain for this profile. "
                + "Scan a fresh enrollment QR code to reconnect."
        case .serverRejected(let detail):
            let trimmed = detail?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if !trimmed.isEmpty {
                return "The server rejected this device's credential (\(trimmed)). "
                    + "The client secret may have expired or been revoked. "
                    + "Scan a fresh enrollment QR code to reconnect."
            }
            return "The server rejected this device's credential because the client secret expired, "
                + "was revoked, or the identity was disabled. Scan a fresh enrollment QR code to reconnect."
        case .deviceRevoked:
            return "This device was revoked and its local credentials were wiped. "
                + "Scan a fresh enrollment QR code to reconnect."
        }
    }
}

/// Typed domain error mapped from Boveda API error codes, transport failures, and local security gates.
public enum BovedaError: Error, LocalizedError, Sendable, Equatable {
    /// Requested resource was not found (`404` / `not_found`).
    case notFound
    /// Caller is not authenticated or credentials were rejected (`401` / `unauthorized`),
    /// carrying the server's detail message when present.
    case unauthorized(detail: String? = nil)
    /// Policy evaluator denied the request (`403` / `forbidden`), carrying the evaluator's reason string.
    case forbidden(reason: String)
    /// Optimistic concurrency version conflict (`409` / `version_conflict`).
    case conflict(currentVersion: Int?)
    /// Server rate-limited the caller (`429` / `rate_limited`).
    case rateLimited(retryAfter: TimeInterval?)
    /// Resource already exists (`409` / `already_exists`).
    case alreadyExists
    /// Non-empty folder deletion was attempted without recursive deletion (`409` / `folder_not_empty`).
    case folderNotEmpty
    /// Request failed server or client input validation (`400` / `422` / `invalid_input`).
    case invalidInput(message: String)
    /// Request body exceeded the server's configured limit (`413` / `request_too_large`).
    case requestTooLarge
    /// Device has no usable network connectivity.
    case networkUnavailable
    /// Boveda server or storage backend is temporarily unavailable (`5xx` / `unavailable`).
    case serverUnavailable
    /// Stored device credential is no longer usable and requires re-enrollment for a specific cause.
    case credentialInvalidated(reason: CredentialInvalidationReason)
    /// Write operation attempted while offline or against a read-only cache.
    case offlineReadOnly
    /// Request work was cancelled or superseded before completion.
    case cancelled
    /// Unclassified transport or serialization error.
    case transport(message: String)

    public var errorDescription: String? {
        switch self {
        case .notFound:
            return "The requested resource was not found."
        case .unauthorized(let detail):
            let trimmed = detail?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return trimmed.isEmpty ? "Authentication is required or your session has expired." : trimmed
        case .forbidden(let reason):
            return reason.isEmpty ? "Access was denied by vault policy." : reason
        case .conflict(let currentVersion):
            if let currentVersion {
                return "Version conflict: the server now holds version \(currentVersion)."
            }
            return "Version conflict: the secret was modified by another writer."
        case .rateLimited(let retryAfter):
            if let retryAfter {
                let seconds = max(1, Int(ceil(retryAfter)))
                return "Rate limited by server. Try again in \(seconds) seconds."
            }
            return "Rate limited by server. Try again shortly."
        case .alreadyExists:
            return "A resource with that identifier already exists."
        case .folderNotEmpty:
            return "Folder is not empty. Delete its contents or use recursive delete."
        case .invalidInput(let message):
            return message.isEmpty ? "The supplied input is invalid." : message
        case .requestTooLarge:
            return "The request payload exceeds the server size limit."
        case .networkUnavailable:
            return "Network connection is unavailable."
        case .serverUnavailable:
            return "The Boveda server is temporarily unavailable."
        case .credentialInvalidated(let reason):
            return reason.userMessage
        case .offlineReadOnly:
            return "Cannot modify secrets while offline."
        case .cancelled:
            return "Request was cancelled."
        case .transport(let message):
            return message.isEmpty ? "A network transport error occurred." : message
        }
    }
}

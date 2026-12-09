// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Typed domain error mapped from Boveda API error codes, transport failures, and local security gates.
public enum BovedaError: Error, LocalizedError, Sendable, Equatable {
    /// Requested resource was not found (`404` / `not_found`).
    case notFound
    /// Caller is not authenticated or the bearer token was rejected (`401` / `unauthorized`).
    case unauthorized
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
    /// Stored device credential was invalidated (e.g. rejected after refresh or biometric set changed).
    case credentialInvalidated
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
        case .unauthorized:
            return "Authentication is required or your session has expired."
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
        case .credentialInvalidated:
            return "Device credentials are no longer valid. Re-enroll this device to continue."
        case .offlineReadOnly:
            return "Cannot modify secrets while offline."
        case .cancelled:
            return "Request was cancelled."
        case .transport(let message):
            return message.isEmpty ? "A network transport error occurred." : message
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import OpenAPIRuntime

/// Maps Boveda API error payloads, HTTP status codes, and transport errors into `BovedaError`.
public enum BovedaErrorMapper {
    /// Maps an API error code, message, HTTP status code, and optional `Retry-After` interval into `BovedaError`.
    public static func mapAPIError(
        statusCode: Int,
        code: String?,
        message: String?,
        retryAfter: TimeInterval? = nil
    ) -> BovedaError {
        let normalizedCode = code?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        let trimmedMessage = message?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if let byCode = mapByCode(normalizedCode, message: trimmedMessage, retryAfter: retryAfter) {
            return byCode
        }
        return mapByStatusCode(statusCode, message: trimmedMessage, retryAfter: retryAfter)
    }

    private static let staticCodeErrors: [String: BovedaError] = [
        "not_found": .notFound,
        "already_exists": .alreadyExists,
        "folder_not_empty": .folderNotEmpty,
        "request_too_large": .requestTooLarge,
        "unavailable": .serverUnavailable,
    ]

    private static func mapByCode(
        _ normalizedCode: String,
        message: String,
        retryAfter: TimeInterval?
    ) -> BovedaError? {
        if let mapped = staticCodeErrors[normalizedCode] {
            return mapped
        }
        switch normalizedCode {
        case "unauthorized":
            return .unauthorized(detail: message.isEmpty ? nil : message)
        case "forbidden":
            return .forbidden(reason: message)
        case "version_conflict":
            return .conflict(currentVersion: parseCurrentVersion(from: message))
        case "rate_limited":
            return .rateLimited(retryAfter: retryAfter)
        case "invalid_input":
            return .invalidInput(message: message)
        default:
            return nil
        }
    }

    private static func mapByStatusCode(
        _ statusCode: Int,
        message: String,
        retryAfter: TimeInterval?
    ) -> BovedaError {
        switch statusCode {
        case 400, 422:
            return .invalidInput(message: message)
        case 401:
            return .unauthorized(detail: message.isEmpty ? nil : message)
        case 403:
            return .forbidden(reason: message)
        case 404:
            return .notFound
        case 409:
            return .conflict(currentVersion: parseCurrentVersion(from: message))
        case 413:
            return .requestTooLarge
        case 429:
            return .rateLimited(retryAfter: retryAfter)
        case 500...599:
            return .serverUnavailable
        default:
            let fallback = message.isEmpty ? "Unexpected HTTP status \(statusCode)." : message
            return .transport(message: fallback)
        }
    }

    /// Maps an arbitrary thrown error (including `OpenAPIRuntime.ClientError` and `URLError`) into `BovedaError`.
    public static func mapThrownError(_ error: any Error) -> BovedaError {
        if let bovedaError = error as? BovedaError {
            return bovedaError
        }
        if let clientError = error as? ClientError {
            return mapThrownError(clientError.underlyingError)
        }
        if let urlError = error as? URLError {
            switch urlError.code {
            case .cancelled:
                return .cancelled
            case .notConnectedToInternet,
                .dataNotAllowed,
                .internationalRoamingOff,
                .networkConnectionLost:
                return .networkUnavailable
            default:
                return .transport(message: urlError.localizedDescription)
            }
        }
        if error is CancellationError {
            return .cancelled
        }
        return .transport(message: error.localizedDescription)
    }

    /// Extracts the server's current secret version from conflict messages such as
    /// `"version conflict: expected version 1, current version is 2"`.
    internal static func parseCurrentVersion(from message: String) -> Int? {
        let lowercased = message.lowercased()
        guard let markerRange = lowercased.range(of: "current version is ") else {
            return nil
        }
        let suffix = lowercased[markerRange.upperBound...]
        let digits = suffix.prefix { $0.isASCII && $0.isNumber }
        guard !digits.isEmpty else {
            return nil
        }
        return Int(digits)
    }
}

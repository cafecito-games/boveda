// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Authenticated caller metadata and effective policy scope returned by `/v1/auth/whoami`.
public struct WhoAmI: Sendable, Equatable, Hashable, Codable {
    public let identityID: String
    public let identityName: String
    public let authType: IdentityAuthType
    public let authMethod: String
    public let isAdmin: Bool
    public let networkScope: String
    public let listener: String
    public let expiresAt: Date?
    public let policies: [PolicyRule]

    public init(
        identityID: String,
        identityName: String,
        authType: IdentityAuthType,
        authMethod: String,
        isAdmin: Bool,
        networkScope: String,
        listener: String,
        expiresAt: Date? = nil,
        policies: [PolicyRule] = []
    ) {
        self.identityID = identityID
        self.identityName = identityName
        self.authType = authType
        self.authMethod = authMethod
        self.isAdmin = isAdmin
        self.networkScope = networkScope
        self.listener = listener
        self.expiresAt = expiresAt
        self.policies = policies
    }
}

/// Short-lived bearer token issued by login or token renewal.
///
/// Deliberately non-codable and redacted because it carries an `AccessToken`.
public struct TokenResponse: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public let accessToken: AccessToken
    public let tokenType: String
    public let expiresAt: Date
    public let maxExpiresAt: Date
    public let identityID: String
    public let identityName: String

    public var description: String {
        "TokenResponse(identityID: \(identityID), identityName: \(identityName), "
            + "expiresAt: \(expiresAt), accessToken: \(accessToken.description))"
    }

    public var debugDescription: String {
        description
    }

    public init(
        accessToken: AccessToken,
        tokenType: String,
        expiresAt: Date,
        maxExpiresAt: Date,
        identityID: String,
        identityName: String
    ) {
        self.accessToken = accessToken
        self.tokenType = tokenType
        self.expiresAt = expiresAt
        self.maxExpiresAt = maxExpiresAt
        self.identityID = identityID
        self.identityName = identityName
    }
}

/// High-level authentication lifecycle state surfaced to the application layer.
public enum AuthState: Sendable, Equatable {
    case unauthenticated
    case authenticated(identityID: String, identityName: String, expiresAt: Date, maxExpiresAt: Date)
    case invalidated(CredentialInvalidationReason)
}

/// One-time device enrollment payload scanned from `boveda identity provision --qr`.
///
/// Deliberately non-encodable and redacted because it carries a `ClientSecret`.
public struct EnrollmentPayload: Sendable, Equatable, CustomStringConvertible,
    CustomDebugStringConvertible, CustomReflectable {
    public static let supportedVersion = 1

    public let version: Int
    public let baseURL: URL
    public let identityID: String
    public let clientID: String
    public let clientSecret: ClientSecret
    public let name: String

    public var description: String {
        "EnrollmentPayload(v: \(version), url: \(baseURL.absoluteString), "
            + "identityID: \(identityID), clientID: \(clientID), name: \(name), "
            + "clientSecret: \(clientSecret.description))"
    }

    public var debugDescription: String {
        description
    }

    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "version": version,
                "baseURL": baseURL.absoluteString,
                "identityID": identityID,
                "clientID": clientID,
                "name": name,
                "clientSecret": clientSecret.description,
            ],
            displayStyle: .struct
        )
    }

    public init(
        version: Int = EnrollmentPayload.supportedVersion,
        baseURL: URL,
        identityID: String,
        clientID: String,
        clientSecret: ClientSecret,
        name: String
    ) {
        self.version = version
        self.baseURL = baseURL
        self.identityID = identityID
        self.clientID = clientID
        self.clientSecret = clientSecret
        self.name = name
    }

    /// Decodes a QR enrollment payload from raw UTF-8 JSON bytes and validates required fields.
    public static func decode(from jsonData: Data) throws -> EnrollmentPayload {
        let raw: WireEnrollmentPayload
        do {
            raw = try JSONDecoder().decode(WireEnrollmentPayload.self, from: jsonData)
        } catch {
            throw BovedaError.invalidInput(message: "Invalid enrollment QR payload format.")
        }

        guard raw.version == supportedVersion else {
            throw BovedaError.invalidInput(message: "Unsupported enrollment payload version \(raw.version).")
        }

        let trimmedURL = raw.url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard
            let parsedURL = URL(string: trimmedURL),
            let scheme = parsedURL.scheme?.lowercased(),
            scheme == "https" || scheme == "http",
            let host = parsedURL.host,
            !host.isEmpty
        else {
            throw BovedaError.invalidInput(message: "Enrollment payload contains an invalid server URL.")
        }

        let trimmedIdentityID = raw.identityID.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedClientID = raw.clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedSecret = raw.clientSecret.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = raw.name.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !trimmedIdentityID.isEmpty, !trimmedClientID.isEmpty, !trimmedSecret.isEmpty, !trimmedName.isEmpty else {
            throw BovedaError.invalidInput(message: "Enrollment payload is missing required credential fields.")
        }

        return EnrollmentPayload(
            version: raw.version,
            baseURL: parsedURL,
            identityID: trimmedIdentityID,
            clientID: trimmedClientID,
            clientSecret: ClientSecret(trimmedSecret),
            name: trimmedName
        )
    }

    /// Decodes a QR enrollment payload from a UTF-8 JSON string.
    public static func decode(from jsonString: String) throws -> EnrollmentPayload {
        try decode(from: Data(jsonString.utf8))
    }
}

private struct WireEnrollmentPayload: Decodable {
    let version: Int
    let url: String
    let identityID: String
    let clientID: String
    let clientSecret: String
    let name: String

    enum CodingKeys: String, CodingKey {
        case version = "v"
        case url
        case identityID = "identity_id"
        case clientID = "client_id"
        case clientSecret = "client_secret"
        case name
    }
}

/// Non-sensitive metadata describing an enrolled Boveda server profile.
public struct ServerProfile: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let id: UUID
    public let name: String
    public let baseURL: URL
    public let identityID: String
    public let clientID: String
    public let createdAt: Date

    public init(
        id: UUID = UUID(),
        name: String,
        baseURL: URL,
        identityID: String,
        clientID: String,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.baseURL = baseURL
        self.identityID = identityID
        self.clientID = clientID
        self.createdAt = createdAt
    }
}

/// Secret-free diagnostic record captured by the HTTP transport for troubleshooting.
public struct RequestDiagnostic: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let id: UUID
    public let timestamp: Date
    public let operationID: String
    public let method: String
    public let path: String
    public let statusCode: Int?
    public let requestID: String?
    public let durationMilliseconds: Double
    public let errorCode: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        operationID: String,
        method: String,
        path: String,
        statusCode: Int? = nil,
        requestID: String? = nil,
        durationMilliseconds: Double,
        errorCode: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.operationID = operationID
        self.method = method
        self.path = path
        self.statusCode = statusCode
        self.requestID = requestID
        self.durationMilliseconds = durationMilliseconds
        self.errorCode = errorCode
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Authentication type for a Boveda identity.
public enum IdentityAuthType: String, Sendable, Equatable, Hashable, CaseIterable, Codable {
    case universal
    case oidc
    case admin
}

/// Network listener scope restriction for an identity.
public enum NetworkScope: String, Sendable, Equatable, Hashable, CaseIterable, Codable {
    case any = "any"
    case privateOnly = "private_only"
}

/// Metadata for a Universal Auth client secret attached to an identity (never holds the secret value).
public struct ClientSecretMetadata: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let id: String
    public let prefix: String
    public let description: String?
    public let createdAt: Date
    public let expiresAt: Date?
    public let revokedAt: Date?

    public init(
        id: String,
        prefix: String,
        description: String? = nil,
        createdAt: Date,
        expiresAt: Date? = nil,
        revokedAt: Date? = nil
    ) {
        self.id = id
        self.prefix = prefix
        self.description = description
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.revokedAt = revokedAt
    }
}

/// Newly minted Universal Auth client secret returned once by the server.
///
/// Deliberately non-codable and redacted because it contains a plaintext `ClientSecret`.
public struct MintedClientSecret: Identifiable, Sendable, Equatable,
    CustomStringConvertible, CustomDebugStringConvertible {
    public let secretID: String
    public let clientID: String
    public let clientSecret: ClientSecret
    public let prefix: String
    public let secretDescription: String?
    public let createdAt: Date
    public let expiresAt: Date?

    public var id: String {
        secretID
    }

    public var description: String {
        "MintedClientSecret(secretID: \(secretID), clientID: \(clientID), "
            + "prefix: \(prefix), clientSecret: \(clientSecret.description))"
    }

    public var debugDescription: String {
        description
    }

    public init(
        secretID: String,
        clientID: String,
        clientSecret: ClientSecret,
        prefix: String,
        secretDescription: String? = nil,
        createdAt: Date,
        expiresAt: Date? = nil
    ) {
        self.secretID = secretID
        self.clientID = clientID
        self.clientSecret = clientSecret
        self.prefix = prefix
        self.secretDescription = secretDescription
        self.createdAt = createdAt
        self.expiresAt = expiresAt
    }
}

/// OIDC trust policy configuration for an OIDC machine identity.
public struct OIDCTrustConfig: Sendable, Equatable, Hashable, Codable {
    public let provider: String?
    public let issuer: String
    public let jwksURL: String?
    public let audience: String
    public let subject: String?
    public let claims: [String: [String]]

    public init(
        provider: String? = nil,
        issuer: String,
        jwksURL: String? = nil,
        audience: String,
        subject: String? = nil,
        claims: [String: [String]] = [:]
    ) {
        self.provider = provider
        self.issuer = issuer
        self.jwksURL = jwksURL
        self.audience = audience
        self.subject = subject
        self.claims = claims
    }
}

/// Machine or operator principal configured in Boveda.
public struct Identity: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let id: String
    public let name: String
    public let description: String?
    public let authType: IdentityAuthType
    public let isAdmin: Bool
    public let disabled: Bool
    public let networkScope: String
    public let allowedCIDRs: [String]
    public let tokenTTLSeconds: Int
    public let maxTTLSeconds: Int
    public let policies: [PolicyRule]
    public let clientSecrets: [ClientSecretMetadata]
    public let oidc: OIDCTrustConfig?
    public let revokedBefore: Date?
    public let createdAt: Date
    public let updatedAt: Date

    public init(
        id: String,
        name: String,
        description: String? = nil,
        authType: IdentityAuthType,
        isAdmin: Bool = false,
        disabled: Bool = false,
        networkScope: String = NetworkScope.any.rawValue,
        allowedCIDRs: [String] = [],
        tokenTTLSeconds: Int = 0,
        maxTTLSeconds: Int = 0,
        policies: [PolicyRule] = [],
        clientSecrets: [ClientSecretMetadata] = [],
        oidc: OIDCTrustConfig? = nil,
        revokedBefore: Date? = nil,
        createdAt: Date,
        updatedAt: Date
    ) {
        self.id = id
        self.name = name
        self.description = description
        self.authType = authType
        self.isAdmin = isAdmin
        self.disabled = disabled
        self.networkScope = networkScope
        self.allowedCIDRs = allowedCIDRs
        self.tokenTTLSeconds = tokenTTLSeconds
        self.maxTTLSeconds = maxTTLSeconds
        self.policies = policies
        self.clientSecrets = clientSecrets
        self.oidc = oidc
        self.revokedBefore = revokedBefore
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

/// Input payload for creating a new identity.
public struct CreateIdentityInput: Sendable, Equatable, Hashable, Codable {
    public let id: String?
    public let name: String
    public let description: String?
    public let authType: IdentityAuthType
    public let isAdmin: Bool
    public let networkScope: String?
    public let allowedCIDRs: [String]?
    public let tokenTTLSeconds: Int?
    public let maxTTLSeconds: Int?
    public let policies: [PolicyRule]
    public let oidc: OIDCTrustConfig?

    public init(
        id: String? = nil,
        name: String,
        description: String? = nil,
        authType: IdentityAuthType,
        isAdmin: Bool = false,
        networkScope: String? = nil,
        allowedCIDRs: [String]? = nil,
        tokenTTLSeconds: Int? = nil,
        maxTTLSeconds: Int? = nil,
        policies: [PolicyRule] = [],
        oidc: OIDCTrustConfig? = nil
    ) {
        self.id = id
        self.name = name
        self.description = description
        self.authType = authType
        self.isAdmin = isAdmin
        self.networkScope = networkScope
        self.allowedCIDRs = allowedCIDRs
        self.tokenTTLSeconds = tokenTTLSeconds
        self.maxTTLSeconds = maxTTLSeconds
        self.policies = policies
        self.oidc = oidc
    }
}

/// Input payload for patching mutable fields on an existing identity.
public struct UpdateIdentityInput: Sendable, Equatable, Hashable, Codable {
    public let name: String?
    public let description: String?
    public let isAdmin: Bool?
    public let disabled: Bool?
    public let networkScope: String?
    public let allowedCIDRs: [String]?
    public let tokenTTLSeconds: Int?
    public let maxTTLSeconds: Int?
    public let policies: [PolicyRule]?
    public let oidc: OIDCTrustConfig?

    public init(
        name: String? = nil,
        description: String? = nil,
        isAdmin: Bool? = nil,
        disabled: Bool? = nil,
        networkScope: String? = nil,
        allowedCIDRs: [String]? = nil,
        tokenTTLSeconds: Int? = nil,
        maxTTLSeconds: Int? = nil,
        policies: [PolicyRule]? = nil,
        oidc: OIDCTrustConfig? = nil
    ) {
        self.name = name
        self.description = description
        self.isAdmin = isAdmin
        self.disabled = disabled
        self.networkScope = networkScope
        self.allowedCIDRs = allowedCIDRs
        self.tokenTTLSeconds = tokenTTLSeconds
        self.maxTTLSeconds = maxTTLSeconds
        self.policies = policies
        self.oidc = oidc
    }
}

/// Input payload for minting a new Universal Auth client secret.
public struct CreateClientSecretInput: Sendable, Equatable, Hashable, Codable {
    public let description: String?
    public let expiresAt: Date?

    public init(
        description: String? = nil,
        expiresAt: Date? = nil
    ) {
        self.description = description
        self.expiresAt = expiresAt
    }
}

/// Request to simulate an identity's OIDC trust policy against synthetic claims or a JWT.
public struct OIDCSimulateRequest: Sendable, Equatable, Hashable, Codable {
    public let identityID: String
    public let jwt: String?
    public let claims: [String: JSONValue]?

    public init(
        identityID: String,
        jwt: String? = nil,
        claims: [String: JSONValue]? = nil
    ) {
        self.identityID = identityID
        self.jwt = jwt
        self.claims = claims
    }
}

/// Outcome of a single OIDC claim validation check.
public struct OIDCCheckResult: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let name: String
    public let passed: Bool
    public let expected: String?
    public let actual: String?
    public let detail: String?

    public var id: String {
        name
    }

    public init(
        name: String,
        passed: Bool,
        expected: String? = nil,
        actual: String? = nil,
        detail: String? = nil
    ) {
        self.name = name
        self.passed = passed
        self.expected = expected
        self.actual = actual
        self.detail = detail
    }
}

/// Overall decision and per-claim breakdown from an OIDC simulation.
public struct OIDCSimulateResult: Sendable, Equatable, Hashable, Codable {
    public let allowed: Bool
    public let checks: [OIDCCheckResult]

    public init(allowed: Bool, checks: [OIDCCheckResult]) {
        self.allowed = allowed
        self.checks = checks
    }
}

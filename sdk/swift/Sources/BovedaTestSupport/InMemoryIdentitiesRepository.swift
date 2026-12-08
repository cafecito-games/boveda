// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Thread-safe in-memory fake conforming to `IdentitiesRepository`.
public actor InMemoryIdentitiesRepository: IdentitiesRepository {
    private var identities: [String: Identity] = [:]
    private var nextSecretCounter = 1
    private var nextError: BovedaError?

    public init(initialIdentities: [Identity] = []) {
        for identity in initialIdentities {
            identities[identity.id] = identity
        }
    }

    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    private func consumeNextError() throws {
        if let error = nextError {
            nextError = nil
            throw error
        }
    }

    public func listIdentities() async throws -> [Identity] {
        try consumeNextError()
        return identities.values.sorted { $0.id < $1.id }
    }

    public func getIdentity(id: String) async throws -> Identity {
        try consumeNextError()
        guard let identity = identities[id] else {
            throw BovedaError.notFound
        }
        return identity
    }

    public func createIdentity(_ input: CreateIdentityInput) async throws -> Identity {
        try consumeNextError()
        let resolvedID = input.id ?? input.name.lowercased().replacingOccurrences(of: " ", with: "-")
        guard identities[resolvedID] == nil else {
            throw BovedaError.alreadyExists
        }
        let now = Date()
        let identity = Identity(
            id: resolvedID,
            name: input.name,
            description: input.description,
            authType: input.authType,
            isAdmin: input.isAdmin,
            disabled: false,
            networkScope: input.networkScope ?? NetworkScope.any.rawValue,
            allowedCIDRs: input.allowedCIDRs ?? [],
            tokenTTLSeconds: input.tokenTTLSeconds ?? 0,
            maxTTLSeconds: input.maxTTLSeconds ?? 0,
            policies: input.policies,
            clientSecrets: [],
            oidc: input.oidc,
            revokedBefore: nil,
            createdAt: now,
            updatedAt: now
        )
        identities[resolvedID] = identity
        return identity
    }

    public func updateIdentity(id: String, input: UpdateIdentityInput) async throws -> Identity {
        try consumeNextError()
        guard let existing = identities[id] else {
            throw BovedaError.notFound
        }
        let updated = Identity(
            id: existing.id,
            name: input.name ?? existing.name,
            description: input.description ?? existing.description,
            authType: existing.authType,
            isAdmin: input.isAdmin ?? existing.isAdmin,
            disabled: input.disabled ?? existing.disabled,
            networkScope: input.networkScope ?? existing.networkScope,
            allowedCIDRs: input.allowedCIDRs ?? existing.allowedCIDRs,
            tokenTTLSeconds: input.tokenTTLSeconds ?? existing.tokenTTLSeconds,
            maxTTLSeconds: input.maxTTLSeconds ?? existing.maxTTLSeconds,
            policies: input.policies ?? existing.policies,
            clientSecrets: existing.clientSecrets,
            oidc: input.oidc ?? existing.oidc,
            revokedBefore: existing.revokedBefore,
            createdAt: existing.createdAt,
            updatedAt: Date()
        )
        identities[id] = updated
        return updated
    }

    public func deleteIdentity(id: String) async throws {
        try consumeNextError()
        guard identities.removeValue(forKey: id) != nil else {
            throw BovedaError.notFound
        }
    }

    public func createClientSecret(
        identityID: String,
        input: CreateClientSecretInput
    ) async throws -> MintedClientSecret {
        try consumeNextError()
        guard let existing = identities[identityID] else {
            throw BovedaError.notFound
        }
        let sequence = nextSecretCounter
        nextSecretCounter += 1
        let now = Date()
        let secretID = String(format: "csec_fake_%02d", sequence)
        let prefix = String(format: "bvd_cs_%04d", sequence)
        let rawSecret = "\(prefix)_fake_secret_material_\(sequence)"
        let metadata = ClientSecretMetadata(
            id: secretID,
            prefix: prefix,
            description: input.description,
            createdAt: now,
            expiresAt: input.expiresAt,
            revokedAt: nil
        )
        identities[identityID] = Identity(
            id: existing.id,
            name: existing.name,
            description: existing.description,
            authType: existing.authType,
            isAdmin: existing.isAdmin,
            disabled: existing.disabled,
            networkScope: existing.networkScope,
            allowedCIDRs: existing.allowedCIDRs,
            tokenTTLSeconds: existing.tokenTTLSeconds,
            maxTTLSeconds: existing.maxTTLSeconds,
            policies: existing.policies,
            clientSecrets: existing.clientSecrets + [metadata],
            oidc: existing.oidc,
            revokedBefore: existing.revokedBefore,
            createdAt: existing.createdAt,
            updatedAt: now
        )
        return MintedClientSecret(
            secretID: secretID,
            clientID: identityID,
            clientSecret: ClientSecret(rawSecret),
            prefix: prefix,
            secretDescription: input.description,
            createdAt: now,
            expiresAt: input.expiresAt
        )
    }

    public func revokeClientSecret(identityID: String, secretID: String) async throws {
        try consumeNextError()
        guard let existing = identities[identityID] else {
            throw BovedaError.notFound
        }
        guard existing.clientSecrets.contains(where: { $0.id == secretID }) else {
            throw BovedaError.notFound
        }
        let now = Date()
        let updatedSecrets = existing.clientSecrets.map { secret -> ClientSecretMetadata in
            guard secret.id == secretID else {
                return secret
            }
            return ClientSecretMetadata(
                id: secret.id,
                prefix: secret.prefix,
                description: secret.description,
                createdAt: secret.createdAt,
                expiresAt: secret.expiresAt,
                revokedAt: now
            )
        }
        identities[identityID] = Identity(
            id: existing.id,
            name: existing.name,
            description: existing.description,
            authType: existing.authType,
            isAdmin: existing.isAdmin,
            disabled: existing.disabled,
            networkScope: existing.networkScope,
            allowedCIDRs: existing.allowedCIDRs,
            tokenTTLSeconds: existing.tokenTTLSeconds,
            maxTTLSeconds: existing.maxTTLSeconds,
            policies: existing.policies,
            clientSecrets: updatedSecrets,
            oidc: existing.oidc,
            revokedBefore: existing.revokedBefore,
            createdAt: existing.createdAt,
            updatedAt: now
        )
    }

    public func revokeIdentityTokens(identityID: String) async throws {
        try consumeNextError()
        guard let existing = identities[identityID] else {
            throw BovedaError.notFound
        }
        let now = Date()
        identities[identityID] = Identity(
            id: existing.id,
            name: existing.name,
            description: existing.description,
            authType: existing.authType,
            isAdmin: existing.isAdmin,
            disabled: existing.disabled,
            networkScope: existing.networkScope,
            allowedCIDRs: existing.allowedCIDRs,
            tokenTTLSeconds: existing.tokenTTLSeconds,
            maxTTLSeconds: existing.maxTTLSeconds,
            policies: existing.policies,
            clientSecrets: existing.clientSecrets,
            oidc: existing.oidc,
            revokedBefore: now,
            createdAt: existing.createdAt,
            updatedAt: now
        )
    }
}

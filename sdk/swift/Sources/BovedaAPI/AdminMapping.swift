// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import AdminClient
import BovedaCore
import Foundation
import OpenAPIRuntime

/// Pure mapping functions converting generated `AdminClient` schemas into `BovedaCore` domain types.
internal enum AdminMapping {}

// MARK: - Projects & Environments

extension AdminMapping {
    internal static func mapEnvironment(_ schema: AdminClient.Components.Schemas.Environment) -> ProjectEnvironment {
        ProjectEnvironment(
            slug: schema.slug,
            description: schema.description,
            folders: (schema.folders ?? []).map { SecretPath($0) },
            createdAt: schema.created_at
        )
    }

    internal static func mapProject(_ schema: AdminClient.Components.Schemas.Project) -> Project {
        let mappedEnvironments = schema.environments.additionalProperties.values
            .map(mapEnvironment)
            .sorted { $0.slug < $1.slug }
        return Project(
            slug: schema.slug,
            displayName: schema.display_name,
            description: schema.description,
            environments: mappedEnvironments,
            createdAt: schema.created_at,
            updatedAt: schema.updated_at
        )
    }

    internal static func mapProjects(_ schema: AdminClient.Components.Schemas.ListProjectsResponse) -> [Project] {
        (schema.projects ?? []).map(mapProject)
    }

    internal static func makeCreateProjectRequest(
        _ input: CreateProjectInput
    ) -> AdminClient.Components.Schemas.CreateProjectRequest {
        AdminClient.Components.Schemas.CreateProjectRequest(
            description: input.description,
            display_name: input.displayName,
            environments: input.environments.isEmpty ? nil : input.environments,
            slug: input.slug
        )
    }

    internal static func makeUpdateProjectRequest(
        _ input: UpdateProjectInput
    ) -> AdminClient.Components.Schemas.UpdateProjectRequest {
        AdminClient.Components.Schemas.UpdateProjectRequest(
            description: input.description,
            display_name: input.displayName
        )
    }

    internal static func makeCreateEnvironmentRequest(
        _ input: CreateEnvironmentInput
    ) -> AdminClient.Components.Schemas.CreateEnvironmentRequest {
        AdminClient.Components.Schemas.CreateEnvironmentRequest(
            description: input.description,
            slug: input.slug
        )
    }
}

// MARK: - Identities & Policies

extension AdminMapping {
    internal static func mapPolicyRule(_ schema: AdminClient.Components.Schemas.PolicyRule) -> PolicyRule {
        PolicyRule(
            effect: PolicyEffect(rawValue: schema.effect.lowercased()) ?? .deny,
            projects: schema.projects ?? [],
            environments: schema.environments ?? [],
            paths: schema.paths ?? [],
            actions: schema.actions ?? []
        )
    }

    internal static func makePolicyRule(_ rule: PolicyRule) -> AdminClient.Components.Schemas.PolicyRule {
        AdminClient.Components.Schemas.PolicyRule(
            actions: rule.actions,
            effect: rule.effect.rawValue,
            environments: rule.environments,
            paths: rule.paths,
            projects: rule.projects
        )
    }

    internal static func mapClientSecretMetadata(
        _ schema: AdminClient.Components.Schemas.ClientSecretRecord
    ) -> ClientSecretMetadata {
        ClientSecretMetadata(
            id: schema.id,
            prefix: schema.prefix,
            description: schema.description,
            createdAt: schema.created_at,
            expiresAt: schema.expires_at,
            revokedAt: schema.revoked_at
        )
    }

    internal static func mapMintedClientSecret(
        _ schema: AdminClient.Components.Schemas.CreateClientSecretResponse
    ) -> MintedClientSecret {
        MintedClientSecret(
            secretID: schema.secret_id,
            clientID: schema.client_id,
            clientSecret: ClientSecret(schema.client_secret),
            prefix: schema.prefix,
            secretDescription: schema.description,
            createdAt: schema.created_at,
            expiresAt: schema.expires_at
        )
    }

    internal static func mapOIDCTrustConfig(_ schema: AdminClient.Components.Schemas.OIDCConfig) -> OIDCTrustConfig {
        var claimsMap: [String: [String]] = [:]
        if let rawClaims = schema.claims?.additionalProperties {
            for (key, value) in rawClaims {
                claimsMap[key] = value ?? []
            }
        }
        return OIDCTrustConfig(
            provider: schema.provider,
            issuer: schema.issuer,
            jwksURL: schema.jwks_url,
            audience: schema.audience,
            subject: schema.subject,
            claims: claimsMap
        )
    }

    internal static func makeOIDCTrustConfig(_ config: OIDCTrustConfig) -> AdminClient.Components.Schemas.OIDCConfig {
        let claimsPayload: AdminClient.Components.Schemas.OIDCConfig.claimsPayload?
        if config.claims.isEmpty {
            claimsPayload = nil
        } else {
            let mapped = config.claims.mapValues { Optional($0) }
            claimsPayload = AdminClient.Components.Schemas.OIDCConfig.claimsPayload(additionalProperties: mapped)
        }
        return AdminClient.Components.Schemas.OIDCConfig(
            audience: config.audience,
            claims: claimsPayload,
            issuer: config.issuer,
            jwks_url: config.jwksURL,
            provider: config.provider,
            subject: config.subject
        )
    }

    internal static func mapIdentity(_ schema: AdminClient.Components.Schemas.Identity) -> Identity {
        Identity(
            id: schema.id,
            name: schema.name,
            description: schema.description,
            authType: IdentityAuthType(rawValue: schema.auth_type.lowercased()) ?? .universal,
            isAdmin: schema.is_admin ?? false,
            disabled: schema.disabled ?? false,
            networkScope: schema.network_scope,
            allowedCIDRs: schema.allowed_cidrs ?? [],
            tokenTTLSeconds: Int(schema.token_ttl_seconds),
            maxTTLSeconds: Int(schema.max_ttl_seconds),
            policies: (schema.policies ?? []).map(mapPolicyRule),
            clientSecrets: (schema.client_secrets ?? []).map(mapClientSecretMetadata),
            oidc: schema.oidc.map(mapOIDCTrustConfig),
            revokedBefore: schema.revoked_before,
            createdAt: schema.created_at,
            updatedAt: schema.updated_at
        )
    }

    internal static func mapIdentities(_ schema: AdminClient.Components.Schemas.ListIdentitiesResponse) -> [Identity] {
        (schema.identities ?? []).map(mapIdentity)
    }

    internal static func makeCreateIdentityRequest(
        _ input: CreateIdentityInput
    ) -> AdminClient.Components.Schemas.CreateIdentityRequest {
        AdminClient.Components.Schemas.CreateIdentityRequest(
            allowed_cidrs: input.allowedCIDRs,
            auth_type: input.authType.rawValue,
            description: input.description,
            id: input.id,
            is_admin: input.isAdmin ? true : nil,
            max_ttl_seconds: input.maxTTLSeconds.map(Int64.init),
            name: input.name,
            network_scope: input.networkScope,
            oidc: input.oidc.map(makeOIDCTrustConfig),
            policies: input.policies.isEmpty ? nil : input.policies.map(makePolicyRule),
            token_ttl_seconds: input.tokenTTLSeconds.map(Int64.init)
        )
    }

    internal static func makeUpdateIdentityRequest(
        _ input: UpdateIdentityInput
    ) -> AdminClient.Components.Schemas.UpdateIdentityRequest {
        AdminClient.Components.Schemas.UpdateIdentityRequest(
            allowed_cidrs: input.allowedCIDRs,
            description: input.description,
            disabled: input.disabled,
            is_admin: input.isAdmin,
            max_ttl_seconds: input.maxTTLSeconds.map(Int64.init),
            name: input.name,
            network_scope: input.networkScope,
            oidc: input.oidc.map(makeOIDCTrustConfig),
            policies: input.policies?.map(makePolicyRule),
            token_ttl_seconds: input.tokenTTLSeconds.map(Int64.init)
        )
    }

    internal static func makeCreateClientSecretRequest(
        _ input: CreateClientSecretInput
    ) -> AdminClient.Components.Schemas.CreateClientSecretRequest {
        AdminClient.Components.Schemas.CreateClientSecretRequest(
            description: input.description,
            expires_at: input.expiresAt
        )
    }
}

// MARK: - Policy Check, OIDC Simulation, Audit & Status

extension AdminMapping {
    internal static func makePolicyCheckRequest(
        _ request: PolicyCheckRequest
    ) -> AdminClient.Components.Schemas.PolicyCheckRequest {
        AdminClient.Components.Schemas.PolicyCheckRequest(
            action: request.action,
            environment: request.environment,
            identity_id: request.identityID,
            listener: request.listener,
            path: request.path.rawValue,
            project: request.project,
            source_ip: request.sourceIP
        )
    }

    internal static func mapPolicyCheckResult(
        _ schema: AdminClient.Components.Schemas.PolicyCheckResponse
    ) -> PolicyCheckResult {
        PolicyCheckResult(
            allowed: schema.allowed,
            reason: schema.reason,
            trace: PolicyEvaluationTrace(
                matchedRule: schema.matched_rule.map(mapPolicyRule),
                deniedByRule: schema.denied_by_rule.map(mapPolicyRule)
            )
        )
    }

    internal static func makeOIDCSimulateRequest(
        _ request: OIDCSimulateRequest
    ) throws -> AdminClient.Components.Schemas.OIDCSimulateRequest {
        let claimsPayload: AdminClient.Components.Schemas.OIDCSimulateRequest.claimsPayload?
        if let claims = request.claims {
            var converted: [String: OpenAPIValueContainer] = [:]
            for (key, value) in claims {
                converted[key] = try convertJSONValue(value)
            }
            claimsPayload = AdminClient.Components.Schemas.OIDCSimulateRequest.claimsPayload(
                additionalProperties: converted
            )
        } else {
            claimsPayload = nil
        }
        return AdminClient.Components.Schemas.OIDCSimulateRequest(
            claims: claimsPayload,
            identity_id: request.identityID,
            jwt: request.jwt
        )
    }

    internal static func mapOIDCSimulateResult(
        _ schema: AdminClient.Components.Schemas.OIDCSimulateResponse
    ) -> OIDCSimulateResult {
        let checks = (schema.checks ?? []).map { check in
            OIDCCheckResult(
                name: check.name,
                passed: check.passed,
                expected: check.expected,
                actual: check.actual,
                detail: check.detail
            )
        }
        return OIDCSimulateResult(allowed: schema.allowed, checks: checks)
    }

    internal static func mapAuditEvent(_ schema: AdminClient.Components.Schemas.AuditEvent) -> AuditEvent {
        AuditEvent(
            id: schema.id,
            timestamp: schema.timestamp,
            requestID: schema.request_id,
            actorID: schema.actor_id,
            actorName: schema.actor_name,
            authMethod: schema.auth_method,
            listener: schema.listener,
            sourceIP: schema.source_ip,
            action: schema.action,
            project: schema.project,
            environment: schema.environment,
            path: schema.path,
            secretName: schema.secret_name,
            outcome: schema.outcome,
            errorCode: schema.error_code,
            detail: schema.detail
        )
    }

    internal static func mapAuditEvents(_ schema: AdminClient.Components.Schemas.ListAuditResponse) -> [AuditEvent] {
        (schema.events ?? []).map(mapAuditEvent)
    }

    internal static func mapAdminStatus(_ schema: AdminClient.Components.Schemas.VaultStatusResponse) -> AdminStatus {
        AdminStatus(
            version: schema.version,
            storageDriver: schema.storage_driver,
            storageBucket: schema.storage_bucket,
            storagePrefix: schema.storage_prefix,
            activeKEKID: schema.active_kek_id,
            publicURL: schema.public_url,
            projectCount: Int(schema.project_count),
            environmentCount: Int(schema.environment_count),
            secretCount: Int(schema.secret_count),
            identityCount: Int(schema.identity_count),
            auditBuffered: Int(schema.audit_buffered),
            lastAuditFlushAt: schema.last_audit_flush_at,
            uptimeSeconds: schema.uptime_seconds
        )
    }

    internal static func mapError(
        statusCode: Int,
        payload: AdminClient.Components.Schemas._Error,
        retryAfter: TimeInterval? = ResponseHeaderContext.current?.retryAfter
    ) -> BovedaError {
        BovedaErrorMapper.mapAPIError(
            statusCode: statusCode,
            code: payload.code,
            message: payload.error,
            retryAfter: retryAfter
        )
    }

    private static func convertJSONValue(_ value: JSONValue) throws -> OpenAPIValueContainer {
        let data = try JSONEncoder().encode(value)
        return try JSONDecoder().decode(OpenAPIValueContainer.self, from: data)
    }
}

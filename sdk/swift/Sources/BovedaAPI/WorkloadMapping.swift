// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import WorkloadClient

/// Pure mapping functions converting generated `WorkloadClient` schemas into `BovedaCore` domain types.
internal enum WorkloadMapping {
    internal static func mapHealth(_ schema: WorkloadClient.Components.Schemas.HealthResponse) -> ServerHealth {
        ServerHealth(
            status: schema.status,
            listener: schema.listener,
            version: schema.version
        )
    }

    internal static func mapTokenResponse(_ schema: WorkloadClient.Components.Schemas.TokenResponse) -> TokenResponse {
        TokenResponse(
            accessToken: AccessToken(schema.access_token),
            tokenType: schema.token_type,
            expiresAt: schema.expires_at,
            maxExpiresAt: schema.max_expires_at,
            identityID: schema.identity_id,
            identityName: schema.identity_name
        )
    }

    internal static func mapPolicyRule(_ schema: WorkloadClient.Components.Schemas.PolicyRule) -> PolicyRule {
        PolicyRule(
            effect: PolicyEffect(rawValue: schema.effect.lowercased()) ?? .deny,
            projects: schema.projects ?? [],
            environments: schema.environments ?? [],
            paths: schema.paths ?? [],
            actions: schema.actions ?? []
        )
    }

    internal static func mapWhoAmI(_ schema: WorkloadClient.Components.Schemas.WhoAmIResponse) -> WhoAmI {
        WhoAmI(
            identityID: schema.identity_id,
            identityName: schema.identity_name,
            authType: IdentityAuthType(rawValue: schema.auth_type.lowercased()) ?? .universal,
            authMethod: schema.auth_method,
            isAdmin: schema.is_admin,
            networkScope: schema.network_scope,
            listener: schema.listener,
            expiresAt: schema.expires_at,
            policies: (schema.policies ?? []).map(mapPolicyRule)
        )
    }

    internal static func mapFolder(_ schema: WorkloadClient.Components.Schemas.FolderInfo) -> Folder {
        Folder(
            path: SecretPath(schema.path),
            secretCount: Int(schema.secret_count)
        )
    }

    internal static func mapFolders(_ schema: WorkloadClient.Components.Schemas.ListFoldersResponse) -> [Folder] {
        (schema.folders ?? []).map(mapFolder)
    }

    internal static func mapSecretMetadata(_ schema: WorkloadClient.Components.Schemas.SecretItem) -> SecretMetadata {
        SecretMetadata(
            project: schema.project,
            environment: schema.environment,
            path: SecretPath(schema.path),
            name: schema.name,
            version: Int(schema.version),
            contentType: schema.content_type,
            notes: schema.notes,
            byteLength: Int(schema.byte_length),
            sha256: schema.sha256,
            createdAt: schema.created_at,
            updatedAt: schema.updated_at,
            createdBy: schema.created_by,
            updatedBy: schema.updated_by
        )
    }

    internal static func mapSecretRecord(
        _ schema: WorkloadClient.Components.Schemas.SecretItem
    ) throws -> SecretRecord {
        let metadata = mapSecretMetadata(schema)
        let hasLoadedValue = (schema.has_value ?? false) || schema.value != nil || schema.encoding != nil
        guard hasLoadedValue else {
            return SecretRecord(metadata: metadata, value: nil, encoding: nil)
        }

        let wireValue = schema.value ?? ""
        let decodedValue = try SecretValue(wireValue: wireValue, encodingString: schema.encoding)
        let resolvedEncoding: SecretEncoding
        if let rawEncoding = schema.encoding, !rawEncoding.isEmpty {
            resolvedEncoding = SecretEncoding(rawValue: rawEncoding) ?? decodedValue.preferredEncoding
        } else {
            resolvedEncoding = .utf8
        }
        return SecretRecord(metadata: metadata, value: decodedValue, encoding: resolvedEncoding)
    }

    internal static func mapSecretList(
        _ schema: WorkloadClient.Components.Schemas.ListSecretsResponse
    ) throws -> [SecretRecord] {
        try (schema.secrets ?? []).map(mapSecretRecord)
    }

    internal static func mapSecretVersion(
        _ schema: WorkloadClient.Components.Schemas.SecretVersionSummary
    ) throws -> SecretVersion {
        let hasLoadedValue = schema.value != nil || schema.encoding != nil
        let decodedValue: SecretValue?
        let resolvedEncoding: SecretEncoding?
        if hasLoadedValue {
            let value = try SecretValue(wireValue: schema.value ?? "", encodingString: schema.encoding)
            decodedValue = value
            if let rawEncoding = schema.encoding, !rawEncoding.isEmpty {
                resolvedEncoding = SecretEncoding(rawValue: rawEncoding) ?? value.preferredEncoding
            } else {
                resolvedEncoding = .utf8
            }
        } else {
            decodedValue = nil
            resolvedEncoding = nil
        }

        return SecretVersion(
            version: Int(schema.version),
            contentType: schema.content_type,
            notes: schema.notes,
            byteLength: Int(schema.byte_length),
            sha256: schema.sha256,
            createdAt: schema.created_at,
            createdBy: schema.created_by,
            value: decodedValue,
            encoding: resolvedEncoding
        )
    }

    internal static func mapSecretVersionList(
        _ schema: WorkloadClient.Components.Schemas.ListSecretVersionsResponse
    ) throws -> SecretVersionList {
        SecretVersionList(
            project: schema.project,
            environment: schema.environment,
            path: SecretPath(schema.path),
            name: schema.name,
            currentVersion: Int(schema.current_version),
            versions: try (schema.versions ?? []).map(mapSecretVersion)
        )
    }

    internal static func makePutSecretRequest(
        _ input: PutSecretInput
    ) -> WorkloadClient.Components.Schemas.PutSecretRequest {
        let encoded = input.value.wireEncoded()
        return WorkloadClient.Components.Schemas.PutSecretRequest(
            content_type: input.contentType,
            create_folders: input.createFolders ? true : nil,
            encoding: encoded.encoding.rawValue,
            expected_version: input.expectedVersion.map(Int64.init),
            notes: input.notes,
            path: input.path.rawValue,
            value: encoded.value
        )
    }

    internal static func makeRollbackSecretRequest(
        _ input: RollbackSecretInput
    ) -> WorkloadClient.Components.Schemas.RollbackSecretRequest {
        WorkloadClient.Components.Schemas.RollbackSecretRequest(
            notes: input.notes,
            path: input.path.rawValue,
            target_version: Int64(input.targetVersion)
        )
    }

    internal static func mapError(
        statusCode: Int,
        payload: WorkloadClient.Components.Schemas._Error,
        retryAfter: TimeInterval? = ResponseHeaderContext.current?.retryAfter
    ) -> BovedaError {
        BovedaErrorMapper.mapAPIError(
            statusCode: statusCode,
            code: payload.code,
            message: payload.error,
            retryAfter: retryAfter
        )
    }
}

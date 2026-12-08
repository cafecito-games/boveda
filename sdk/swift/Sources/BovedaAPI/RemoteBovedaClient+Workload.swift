// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import WorkloadClient

// MARK: - AuthAPIProtocol

extension RemoteBovedaClient: AuthAPIProtocol {
    public func universalLogin(clientID: String, clientSecret: ClientSecret) async throws -> TokenResponse {
        try await perform {
            let body = clientSecret.withRawValue { rawSecret in
                WorkloadClient.Components.Schemas.LoginUniversalRequest(
                    client_id: clientID,
                    client_secret: rawSecret
                )
            }
            let output = try await unauthenticatedWorkloadClient.universalLogin(body: .json(body))
            switch output {
            case .ok(let okResponse):
                return WorkloadMapping.mapTokenResponse(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func oidcLogin(identityID: String, jwt: String) async throws -> TokenResponse {
        try await perform {
            let body = WorkloadClient.Components.Schemas.LoginOIDCRequest(
                identity_id: identityID,
                jwt: jwt
            )
            let output = try await unauthenticatedWorkloadClient.oidcLogin(body: .json(body))
            switch output {
            case .ok(let okResponse):
                return WorkloadMapping.mapTokenResponse(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func renewToken(accessToken: AccessToken) async throws -> TokenResponse {
        try await perform {
            let client = explicitTokenWorkloadClient(token: accessToken)
            let output = try await client.renewToken()
            switch output {
            case .ok(let okResponse):
                return WorkloadMapping.mapTokenResponse(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func revokeToken(accessToken: AccessToken) async throws {
        try await perform {
            let client = explicitTokenWorkloadClient(token: accessToken)
            let output = try await client.revokeToken()
            switch output {
            case .noContent:
                return
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func whoami(accessToken: AccessToken) async throws -> WhoAmI {
        try await perform {
            let client = explicitTokenWorkloadClient(token: accessToken)
            let output = try await client.whoami()
            switch output {
            case .ok(let okResponse):
                return WorkloadMapping.mapWhoAmI(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }
}

// MARK: - ServerStatusRepository

extension RemoteBovedaClient: ServerStatusRepository {
    public func healthz() async throws -> ServerHealth {
        try await perform {
            let output = try await workloadClient.healthz()
            switch output {
            case .ok(let okResponse):
                return WorkloadMapping.mapHealth(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func readyz() async throws -> ServerHealth {
        try await perform {
            let output = try await workloadClient.readyz()
            switch output {
            case .ok(let okResponse):
                return WorkloadMapping.mapHealth(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func adminStatus() async throws -> AdminStatus {
        try await perform {
            let output = try await adminClient.getAdminStatus()
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapAdminStatus(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }
}

// MARK: - FoldersRepository

extension RemoteBovedaClient: FoldersRepository {
    public func listFolders(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws -> [Folder] {
        try await perform {
            let output = try await workloadClient.listFolders(
                path: .init(project: project, env: environment),
                query: .init(path: path.rawValue, recursive: recursive)
            )
            switch output {
            case .ok(let okResponse):
                return WorkloadMapping.mapFolders(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func createFolder(
        project: String,
        environment: String,
        path: SecretPath
    ) async throws -> Folder {
        try await perform {
            let output = try await workloadClient.createFolder(
                path: .init(project: project, env: environment),
                body: .json(.init(path: path.rawValue))
            )
            switch output {
            case .created(let createdResponse):
                return WorkloadMapping.mapFolder(try createdResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func deleteFolder(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool
    ) async throws {
        try await perform {
            let output = try await workloadClient.deleteFolder(
                path: .init(project: project, env: environment),
                query: .init(path: path.rawValue, recursive: recursive)
            )
            switch output {
            case .noContent:
                return
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }
}

// MARK: - SecretsRepository

extension RemoteBovedaClient: SecretsRepository {
    public func listSecrets(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool,
        includeValues: Bool
    ) async throws -> [SecretRecord] {
        try await perform {
            let output = try await workloadClient.listSecrets(
                path: .init(project: project, env: environment),
                query: .init(
                    path: path.rawValue,
                    recursive: recursive,
                    include_values: includeValues
                )
            )
            switch output {
            case .ok(let okResponse):
                return try WorkloadMapping.mapSecretList(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func getSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        version: Int?
    ) async throws -> SecretRecord {
        try await perform {
            let output = try await workloadClient.getSecret(
                path: .init(project: project, env: environment, name: name),
                query: .init(
                    path: path.rawValue,
                    version: version.map(String.init)
                )
            )
            switch output {
            case .ok(let okResponse):
                return try WorkloadMapping.mapSecretRecord(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func putSecret(
        project: String,
        environment: String,
        name: String,
        input: PutSecretInput
    ) async throws -> SecretMetadata {
        try await perform {
            let requestBody = WorkloadMapping.makePutSecretRequest(input)
            let output = try await workloadClient.putSecret(
                path: .init(project: project, env: environment, name: name),
                body: .json(requestBody)
            )
            switch output {
            case .ok(let okResponse):
                return WorkloadMapping.mapSecretMetadata(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func deleteSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String
    ) async throws {
        try await perform {
            let output = try await workloadClient.deleteSecret(
                path: .init(project: project, env: environment, name: name),
                query: .init(path: path.rawValue)
            )
            switch output {
            case .noContent:
                return
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func listSecretVersions(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        includeValues: Bool
    ) async throws -> SecretVersionList {
        try await perform {
            let output = try await workloadClient.listSecretVersions(
                path: .init(project: project, env: environment, name: name),
                query: .init(path: path.rawValue, include_values: includeValues)
            )
            switch output {
            case .ok(let okResponse):
                return try WorkloadMapping.mapSecretVersionList(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func rollbackSecret(
        project: String,
        environment: String,
        name: String,
        input: RollbackSecretInput
    ) async throws -> SecretMetadata {
        try await perform {
            let requestBody = WorkloadMapping.makeRollbackSecretRequest(input)
            let output = try await workloadClient.rollbackSecret(
                path: .init(project: project, env: environment, name: name),
                body: .json(requestBody)
            )
            switch output {
            case .ok(let okResponse):
                return WorkloadMapping.mapSecretMetadata(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw WorkloadMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }
}

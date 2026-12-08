// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import AdminClient
import BovedaCore
import Foundation

// MARK: - ProjectsRepository

extension RemoteBovedaClient: ProjectsRepository {
    public func listProjects() async throws -> [Project] {
        try await perform {
            let output = try await adminClient.listProjects()
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapProjects(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func getProject(slug: String) async throws -> Project {
        try await perform {
            let output = try await adminClient.getProject(path: .init(project: slug))
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapProject(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func createProject(_ input: CreateProjectInput) async throws -> Project {
        try await perform {
            let output = try await adminClient.createProject(
                body: .json(AdminMapping.makeCreateProjectRequest(input))
            )
            switch output {
            case .created(let createdResponse):
                return AdminMapping.mapProject(try createdResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func updateProject(slug: String, input: UpdateProjectInput) async throws -> Project {
        try await perform {
            let output = try await adminClient.updateProject(
                path: .init(project: slug),
                body: .json(AdminMapping.makeUpdateProjectRequest(input))
            )
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapProject(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func deleteProject(slug: String) async throws {
        try await perform {
            let output = try await adminClient.deleteProject(path: .init(project: slug))
            switch output {
            case .noContent:
                return
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func createEnvironment(project: String, input: CreateEnvironmentInput) async throws -> ProjectEnvironment {
        try await perform {
            let output = try await adminClient.createEnvironment(
                path: .init(project: project),
                body: .json(AdminMapping.makeCreateEnvironmentRequest(input))
            )
            switch output {
            case .created(let createdResponse):
                return AdminMapping.mapEnvironment(try createdResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func deleteEnvironment(project: String, environment: String) async throws {
        try await perform {
            let output = try await adminClient.deleteEnvironment(
                path: .init(project: project, env: environment)
            )
            switch output {
            case .noContent:
                return
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }
}

// MARK: - IdentitiesRepository

extension RemoteBovedaClient: IdentitiesRepository {
    public func listIdentities() async throws -> [Identity] {
        try await perform {
            let output = try await adminClient.listIdentities()
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapIdentities(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func getIdentity(id: String) async throws -> Identity {
        try await perform {
            let output = try await adminClient.getIdentity(path: .init(id: id))
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapIdentity(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func createIdentity(_ input: CreateIdentityInput) async throws -> Identity {
        try await perform {
            let output = try await adminClient.createIdentity(
                body: .json(AdminMapping.makeCreateIdentityRequest(input))
            )
            switch output {
            case .created(let createdResponse):
                return AdminMapping.mapIdentity(try createdResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func updateIdentity(id: String, input: UpdateIdentityInput) async throws -> Identity {
        try await perform {
            let output = try await adminClient.updateIdentity(
                path: .init(id: id),
                body: .json(AdminMapping.makeUpdateIdentityRequest(input))
            )
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapIdentity(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func deleteIdentity(id: String) async throws {
        try await perform {
            let output = try await adminClient.deleteIdentity(path: .init(id: id))
            switch output {
            case .noContent:
                return
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func createClientSecret(
        identityID: String,
        input: CreateClientSecretInput
    ) async throws -> MintedClientSecret {
        try await perform {
            let output = try await adminClient.createClientSecret(
                path: .init(id: identityID),
                body: .json(AdminMapping.makeCreateClientSecretRequest(input))
            )
            switch output {
            case .created(let createdResponse):
                return AdminMapping.mapMintedClientSecret(try createdResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func revokeClientSecret(identityID: String, secretID: String) async throws {
        try await perform {
            let output = try await adminClient.revokeClientSecret(
                path: .init(id: identityID, secret_id: secretID)
            )
            switch output {
            case .noContent:
                return
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func revokeIdentityTokens(identityID: String) async throws {
        try await perform {
            let output = try await adminClient.revokeIdentityTokens(path: .init(id: identityID))
            switch output {
            case .noContent:
                return
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }
}

// MARK: - AuditRepository, PolicyRepository, BackupRepository

extension RemoteBovedaClient: AuditRepository {
    public func queryAudit(_ query: AuditQuery) async throws -> [AuditEvent] {
        try await perform {
            let sinceString = try query.since.map { try dateTranscoder.encode($0) }
            let untilString = try query.until.map { try dateTranscoder.encode($0) }
            let output = try await adminClient.queryAudit(
                query: .init(
                    actor: query.actor,
                    project: query.project,
                    action: query.action,
                    outcome: query.outcome,
                    since: sinceString,
                    until: untilString,
                    limit: query.limit.map(Int64.init)
                )
            )
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapAuditEvents(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }
}

extension RemoteBovedaClient: PolicyRepository {
    public func checkPolicy(_ request: PolicyCheckRequest) async throws -> PolicyCheckResult {
        try await perform {
            let output = try await adminClient.checkPolicy(
                body: .json(AdminMapping.makePolicyCheckRequest(request))
            )
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapPolicyCheckResult(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }

    public func simulateOIDC(_ request: OIDCSimulateRequest) async throws -> OIDCSimulateResult {
        try await perform {
            let output = try await adminClient.simulateOIDC(
                body: .json(try AdminMapping.makeOIDCSimulateRequest(request))
            )
            switch output {
            case .ok(let okResponse):
                return AdminMapping.mapOIDCSimulateResult(try okResponse.body.json)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }
}

extension RemoteBovedaClient: BackupRepository {
    public func exportBackup() async throws -> Data {
        try await perform {
            let output = try await adminClient.exportBackup()
            switch output {
            case .ok(let okResponse):
                let body = try okResponse.body.binary
                return try await Data(collecting: body, upTo: Self.maxBackupBytes)
            case .default(let statusCode, let errorResponse):
                throw AdminMapping.mapError(statusCode: statusCode, payload: try errorResponse.body.json)
            }
        }
    }
}

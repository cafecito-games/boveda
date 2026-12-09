// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import AdminClient
@testable import BovedaAPI
import BovedaCore
import BovedaTestSupport
import Foundation
import HTTPTypes
import OpenAPIRuntime
import Testing
import WorkloadClient

private struct ErrorFixtureExpectation {
    let filename: String
    let statusCode: Int
    let expected: BovedaError
}

@Suite("OpenAPI Fixture Contract Tests")
struct FixtureContractTests {
    private static let excludedFixtures: Set<String> = [
        "rekeyVault.ok.json",
        "restoreBackup.ok.json",
    ]

    private static let coveredFixtures: Set<String> = [
        "checkPolicy.ok.json", "createClientSecret.ok.json", "createEnvironment.ok.json",
        "createFolder.ok.json", "createIdentity.ok.json", "createProject.ok.json",
        "error.already_exists.json", "error.folder_not_empty.json", "error.forbidden.json",
        "error.invalid_input.json", "error.not_found.json", "error.request_too_large.json",
        "error.unauthorized.json", "error.unavailable.json", "error.validation.json",
        "error.version_conflict.json", "getAdminStatus.ok.json", "getIdentity.ok.json",
        "getProject.ok.json", "getSecret.ok.json", "healthz.ok.json",
        "listFolders.ok.json", "listIdentities.ok.json", "listProjects.ok.json",
        "listSecrets.ok.json", "listSecretVersions.ok.json", "oidcLogin.ok.json",
        "putSecret.ok.json", "queryAudit.ok.json", "readyz.ok.json",
        "renewToken.ok.json", "rollbackSecret.ok.json", "simulateOIDC.ok.json",
        "universalLogin.ok.json", "updateIdentity.ok.json", "updateProject.ok.json",
        "whoami.ok.json",
    ]

    private static func fixturesDirectoryURL() -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("api/testdata/fixtures", isDirectory: true)
    }

    private static func decode<T: Decodable>(_ type: T.Type, fixture filename: String) throws -> T {
        let transcoder = BovedaDateTranscoder()
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            return try transcoder.decode(try container.decode(String.self))
        }
        let data = try loadFixture(filename)
        return try decoder.decode(type, from: data)
    }

    private static func loadFixture(_ filename: String) throws -> Data {
        try Data(contentsOf: fixturesDirectoryURL().appendingPathComponent(filename))
    }

    @Test("Every committed fixture is tested except the two intentionally excluded operations")
    func fixtureInventoryCompleteness() throws {
        let entries = try FileManager.default.contentsOfDirectory(atPath: Self.fixturesDirectoryURL().path)
        let jsonFixtures = Set(entries.filter { $0.hasSuffix(".json") })

        #expect(jsonFixtures.count == 39)
        #expect(jsonFixtures == Self.coveredFixtures.union(Self.excludedFixtures))
        #expect(Self.coveredFixtures.isDisjoint(with: Self.excludedFixtures))
    }

    @Test("Workload health, auth, and folder fixtures decode and map cleanly")
    func workloadHealthAuthFolderFixtures() throws {
        typealias Schemas = WorkloadClient.Components.Schemas

        let healthz = WorkloadMapping.mapHealth(
            try Self.decode(Schemas.HealthResponse.self, fixture: "healthz.ok.json")
        )
        #expect(healthz.status == "ok")
        #expect(healthz.version == "v1.0.0-fixture")

        let readyz = WorkloadMapping.mapHealth(try Self.decode(Schemas.HealthResponse.self, fixture: "readyz.ok.json"))
        #expect(readyz.status == "ready")

        let universal = WorkloadMapping.mapTokenResponse(
            try Self.decode(Schemas.TokenResponse.self, fixture: "universalLogin.ok.json")
        )
        #expect(universal.identityID == "worker-demo")
        #expect(universal.accessToken.withRawValue { $0.hasPrefix("bvd_tok_fixture_") })

        let oidc = WorkloadMapping.mapTokenResponse(
            try Self.decode(Schemas.TokenResponse.self, fixture: "oidcLogin.ok.json")
        )
        #expect(oidc.identityID == "ci-oidc")

        let renewed = WorkloadMapping.mapTokenResponse(
            try Self.decode(Schemas.TokenResponse.self, fixture: "renewToken.ok.json")
        )
        #expect(renewed.maxExpiresAt > renewed.expiresAt)

        let whoami = WorkloadMapping.mapWhoAmI(
            try Self.decode(Schemas.WhoAmIResponse.self, fixture: "whoami.ok.json")
        )
        #expect(whoami.identityID == "worker-demo")
        #expect(whoami.policies.count == 1)

        let createdFolder = WorkloadMapping.mapFolder(
            try Self.decode(Schemas.FolderInfo.self, fixture: "createFolder.ok.json")
        )
        #expect(createdFolder.path == SecretPath("/services/auth"))

        let folders = WorkloadMapping.mapFolders(
            try Self.decode(Schemas.ListFoldersResponse.self, fixture: "listFolders.ok.json")
        )
        #expect(folders.map(\.path.rawValue) == ["/", "/services", "/services/auth"])
    }

    @Test("Workload secret fixtures decode and map cleanly")
    func workloadSecretFixtures() throws {
        typealias Schemas = WorkloadClient.Components.Schemas

        let secret = try WorkloadMapping.mapSecretRecord(
            try Self.decode(Schemas.SecretItem.self, fixture: "getSecret.ok.json")
        )
        #expect(secret.metadata.name == "db_password")
        #expect(secret.metadata.version == 2)
        #expect(secret.value?.withPlaintext { $0 } == "demo-secret-value-v2")

        let list = try WorkloadMapping.mapSecretList(
            try Self.decode(Schemas.ListSecretsResponse.self, fixture: "listSecrets.ok.json")
        )
        #expect(list.count == 1)
        #expect(list[0].metadata.path == SecretPath("/services/auth"))

        let put = WorkloadMapping.mapSecretMetadata(
            try Self.decode(Schemas.SecretItem.self, fixture: "putSecret.ok.json")
        )
        #expect(put.version == 1)

        let rollback = WorkloadMapping.mapSecretMetadata(
            try Self.decode(Schemas.SecretItem.self, fixture: "rollbackSecret.ok.json")
        )
        #expect(rollback.version == 3)
        #expect(rollback.notes == "rollback to v1")

        let versions = try WorkloadMapping.mapSecretVersionList(
            try Self.decode(Schemas.ListSecretVersionsResponse.self, fixture: "listSecretVersions.ok.json")
        )
        #expect(versions.currentVersion == 2)
        #expect(versions.versions.count == 2)
        #expect(versions.versions[0].value?.withPlaintext { $0 } == "demo-secret-value-v1")
        #expect(versions.versions[1].value?.withPlaintext { $0 } == "demo-secret-value-v2")
    }

    @Test("Admin project, environment, and status fixtures decode and map cleanly")
    func adminProjectAndStatusFixtures() throws {
        typealias Schemas = AdminClient.Components.Schemas

        let status = AdminMapping.mapAdminStatus(
            try Self.decode(Schemas.VaultStatusResponse.self, fixture: "getAdminStatus.ok.json")
        )
        #expect(status.activeKEKID == "kek-v1")
        #expect(status.projectCount == 1)

        let created = AdminMapping.mapProject(
            try Self.decode(Schemas.Project.self, fixture: "createProject.ok.json")
        )
        #expect(created.slug == "platform")
        #expect(created.environments.map(\.slug) == ["prod"])

        let fetched = AdminMapping.mapProject(
            try Self.decode(Schemas.Project.self, fixture: "getProject.ok.json")
        )
        #expect(fetched.slug == "platform")

        let updated = AdminMapping.mapProject(
            try Self.decode(Schemas.Project.self, fixture: "updateProject.ok.json")
        )
        #expect(updated.displayName == "Platform Core")

        let listed = AdminMapping.mapProjects(
            try Self.decode(Schemas.ListProjectsResponse.self, fixture: "listProjects.ok.json")
        )
        #expect(listed.count == 1)

        let createdEnv = AdminMapping.mapEnvironment(
            try Self.decode(Schemas.Environment.self, fixture: "createEnvironment.ok.json")
        )
        #expect(createdEnv.slug == "staging")
    }

    @Test("Admin identity, policy, OIDC, and audit fixtures decode and map cleanly")
    func adminIdentityPolicyAuditFixtures() throws {
        typealias Schemas = AdminClient.Components.Schemas

        let created = AdminMapping.mapIdentity(
            try Self.decode(Schemas.Identity.self, fixture: "createIdentity.ok.json")
        )
        #expect(created.id == "worker-demo")

        let fetched = AdminMapping.mapIdentity(
            try Self.decode(Schemas.Identity.self, fixture: "getIdentity.ok.json")
        )
        #expect(fetched.clientSecrets.count == 1)

        let updated = AdminMapping.mapIdentity(
            try Self.decode(Schemas.Identity.self, fixture: "updateIdentity.ok.json")
        )
        #expect(updated.description == "Demo workload identity (updated)")

        let identities = AdminMapping.mapIdentities(
            try Self.decode(Schemas.ListIdentitiesResponse.self, fixture: "listIdentities.ok.json")
        )
        #expect(identities.count == 2)
        #expect(identities[0].oidc?.claims["repository"] == ["cafecito-games/boveda"])

        let minted = AdminMapping.mapMintedClientSecret(
            try Self.decode(Schemas.CreateClientSecretResponse.self, fixture: "createClientSecret.ok.json")
        )
        #expect(minted.secretID == "csec_fixture_01")
        #expect(minted.clientSecret.withRawValue { $0.hasPrefix("bvd_cs_fixture_") })

        let policy = AdminMapping.mapPolicyCheckResult(
            try Self.decode(Schemas.PolicyCheckResponse.self, fixture: "checkPolicy.ok.json")
        )
        #expect(policy.allowed)
        #expect(policy.matchedRule?.effect == .allow)

        let oidcSim = AdminMapping.mapOIDCSimulateResult(
            try Self.decode(Schemas.OIDCSimulateResponse.self, fixture: "simulateOIDC.ok.json")
        )
        #expect(oidcSim.allowed)
        #expect(oidcSim.checks.map(\.name) == ["iss", "aud", "claim:repository"])

        let audit = AdminMapping.mapAuditEvents(
            try Self.decode(Schemas.ListAuditResponse.self, fixture: "queryAudit.ok.json")
        )
        #expect(audit.count == 1)
        #expect(audit[0].requestID == "req_fixture_001")
    }
}

extension FixtureContractTests {
    @Test("All error fixtures decode cleanly and map to exact BovedaError cases")
    func errorFixtures() throws {
        let expectations: [ErrorFixtureExpectation] = [
            .init(filename: "error.already_exists.json", statusCode: 409, expected: .alreadyExists),
            .init(filename: "error.folder_not_empty.json", statusCode: 409, expected: .folderNotEmpty),
            .init(
                filename: "error.forbidden.json",
                statusCode: 403,
                expected: .forbidden(reason: "forbidden: default deny: no matching allow rule")
            ),
            .init(
                filename: "error.invalid_input.json",
                statusCode: 400,
                expected: .invalidInput(message: "validation failed: query parameter 'path' is required (query.path)")
            ),
            .init(filename: "error.not_found.json", statusCode: 404, expected: .notFound),
            .init(filename: "error.request_too_large.json", statusCode: 413, expected: .requestTooLarge),
            .init(
                filename: "error.unauthorized.json",
                statusCode: 401,
                expected: .unauthorized(detail: "unauthorized: missing bearer token")
            ),
            .init(filename: "error.unavailable.json", statusCode: 503, expected: .serverUnavailable),
            .init(
                filename: "error.validation.json",
                statusCode: 422,
                expected: .invalidInput(message: "validation failed: expected number >= 1 (query.limit)")
            ),
            .init(filename: "error.version_conflict.json", statusCode: 409, expected: .conflict(currentVersion: 2)),
        ]

        for entry in expectations {
            let workloadError = try Self.decode(
                WorkloadClient.Components.Schemas._Error.self,
                fixture: entry.filename
            )
            let adminError = try Self.decode(
                AdminClient.Components.Schemas._Error.self,
                fixture: entry.filename
            )
            #expect(workloadError.request_id == "req_fixture_001")
            #expect(adminError.request_id == "req_fixture_001")
            #expect(WorkloadMapping.mapError(statusCode: entry.statusCode, payload: workloadError) == entry.expected)
            #expect(AdminMapping.mapError(statusCode: entry.statusCode, payload: adminError) == entry.expected)
        }
    }

    @Test("RemoteBovedaClient executes end-to-end fixture round-trips including binary backup export")
    func remoteClientEndToEndFixtureCalls() async throws {
        let getSecretFixture = try Self.loadFixture("getSecret.ok.json")
        let listProjectsFixture = try Self.loadFixture("listProjects.ok.json")
        let backupBytes = Data([0x42, 0x56, 0x44, 0x01, 0xFF, 0x00, 0xFE])

        let mockTransport = MockClientTransport { request, _, _, operationID in
            Self.endToEndResponse(
                operationID: operationID,
                request: request,
                getSecretFixture: getSecretFixture,
                listProjectsFixture: listProjectsFixture,
                backupBytes: backupBytes
            )
        }

        let diagnostics = InMemoryDiagnosticsRecorder()
        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            tokenProvider: FakeAuthSession(token: AccessToken("bvd_tok_e2e")),
            transport: BovedaTransport(underlying: mockTransport, diagnostics: diagnostics),
            retryPolicy: .disabled
        )

        let secret = try await client.getSecret(
            project: "platform",
            environment: "prod",
            path: SecretPath("/services/auth"),
            name: "db_password"
        )
        #expect(secret.value?.withPlaintext { $0 } == "demo-secret-value-v2")
        #expect((try await client.listProjects()).map(\.slug) == ["platform"])
        #expect(try await client.exportBackup() == backupBytes)

        let recorded = await diagnostics.recentDiagnostics(limit: 10)
        #expect(Set(recorded.compactMap(\.requestID)) == ["req_e2e_secret", "req_e2e_projects", "req_e2e_backup"])
    }

    private static func endToEndResponse(
        operationID: String,
        request: HTTPRequest,
        getSecretFixture: Data,
        listProjectsFixture: Data,
        backupBytes: Data
    ) -> (HTTPResponse, HTTPBody?) {
        switch operationID {
        case "getSecret":
            #expect(request.headerFields[.authorization] == "Bearer bvd_tok_e2e")
            return (
                HTTPResponse(
                    status: .ok,
                    headerFields: [.contentType: "application/json", HTTPField.Name("X-Request-Id")!: "req_e2e_secret"]
                ),
                HTTPBody(getSecretFixture)
            )
        case "listProjects":
            return (
                HTTPResponse(
                    status: .ok,
                    headerFields: [
                        .contentType: "application/json",
                        HTTPField.Name("X-Request-Id")!: "req_e2e_projects",
                    ]
                ),
                HTTPBody(listProjectsFixture)
            )
        case "exportBackup":
            return (
                HTTPResponse(
                    status: .ok,
                    headerFields: [
                        .contentType: "application/octet-stream",
                        HTTPField.Name("X-Request-Id")!: "req_e2e_backup",
                    ]
                ),
                HTTPBody(backupBytes)
            )
        default:
            Issue.record("Unexpected operation \(operationID)")
            return (HTTPResponse(status: .notFound), nil)
        }
    }
}

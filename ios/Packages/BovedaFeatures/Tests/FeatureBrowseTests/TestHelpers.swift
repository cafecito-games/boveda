// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureShared
import Foundation

/// Thread-safe fake implementing `EnrollmentServicing` for enrollment unit tests.
actor FakeEnrollmentService: EnrollmentServicing {
    private(set) var verifyCalls: [EnrollmentPayload] = []
    private(set) var completeCalls: [EnrollmentPayload] = []

    private var verifyError: BovedaError?
    private var completeError: BovedaError?
    private var healthResponse: ServerHealth
    private var whoamiResponse: WhoAmI

    init(
        health: ServerHealth = ServerHealth(status: "ok", listener: "workload", version: "1.0.0"),
        whoami: WhoAmI = WhoAmI(
            identityID: "boveda-ios-iphone",
            identityName: "Christian's iPhone",
            authType: .universal,
            authMethod: "universal",
            isAdmin: true,
            networkScope: NetworkScope.privateOnly.rawValue,
            listener: "admin",
            policies: [
                PolicyRule(
                    effect: .allow,
                    projects: ["platform"],
                    environments: ["prod"],
                    paths: ["/**"],
                    actions: ["list", "read", "write", "delete"]
                ),
            ]
        )
    ) {
        self.healthResponse = health
        self.whoamiResponse = whoami
    }

    func setVerifyError(_ error: BovedaError?) {
        verifyError = error
    }

    func setCompleteError(_ error: BovedaError?) {
        completeError = error
    }

    func verify(payload: EnrollmentPayload) async throws -> EnrollmentVerification {
        verifyCalls.append(payload)
        if let verifyError {
            throw verifyError
        }
        return EnrollmentVerification(health: healthResponse, whoami: whoamiResponse)
    }

    func completeEnrollment(payload: EnrollmentPayload) async throws -> ServerProfile {
        completeCalls.append(payload)
        if let completeError {
            throw completeError
        }
        return ServerProfile(
            name: payload.name,
            baseURL: payload.baseURL,
            identityID: payload.identityID,
            clientID: payload.clientID
        )
    }
}

/// Spying decorator over `InMemorySecretsRepository` recording every write and read parameter.
actor SpyingSecretsRepository: SecretsRepository {
    struct PutCall: Sendable, Equatable {
        let project: String
        let environment: String
        let name: String
        let path: SecretPath
        let expectedVersion: Int?
        let createFolders: Bool
        let byteCount: Int
    }

    struct ListCall: Sendable, Equatable {
        let project: String
        let environment: String
        let path: SecretPath
        let recursive: Bool
        let includeValues: Bool
    }

    let backing: InMemorySecretsRepository
    private(set) var putCalls: [PutCall] = []
    private(set) var listCalls: [ListCall] = []
    private(set) var getSecretCount = 0
    private(set) var deleteSecretCount = 0
    private(set) var rollbackCount = 0

    init(backing: InMemorySecretsRepository) {
        self.backing = backing
    }

    func listSecrets(
        project: String,
        environment: String,
        path: SecretPath,
        recursive: Bool,
        includeValues: Bool
    ) async throws -> [SecretRecord] {
        listCalls.append(
            ListCall(
                project: project,
                environment: environment,
                path: path,
                recursive: recursive,
                includeValues: includeValues
            )
        )
        return try await backing.listSecrets(
            project: project,
            environment: environment,
            path: path,
            recursive: recursive,
            includeValues: includeValues
        )
    }

    func getSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        version: Int?
    ) async throws -> SecretRecord {
        getSecretCount += 1
        return try await backing.getSecret(
            project: project,
            environment: environment,
            path: path,
            name: name,
            version: version
        )
    }

    func putSecret(
        project: String,
        environment: String,
        name: String,
        input: PutSecretInput
    ) async throws -> SecretMetadata {
        putCalls.append(
            PutCall(
                project: project,
                environment: environment,
                name: name,
                path: input.path,
                expectedVersion: input.expectedVersion,
                createFolders: input.createFolders,
                byteCount: input.value.byteCount
            )
        )
        return try await backing.putSecret(
            project: project,
            environment: environment,
            name: name,
            input: input
        )
    }

    func deleteSecret(
        project: String,
        environment: String,
        path: SecretPath,
        name: String
    ) async throws {
        deleteSecretCount += 1
        try await backing.deleteSecret(
            project: project,
            environment: environment,
            path: path,
            name: name
        )
    }

    func listSecretVersions(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        includeValues: Bool
    ) async throws -> SecretVersionList {
        try await backing.listSecretVersions(
            project: project,
            environment: environment,
            path: path,
            name: name,
            includeValues: includeValues
        )
    }

    func rollbackSecret(
        project: String,
        environment: String,
        name: String,
        input: RollbackSecretInput
    ) async throws -> SecretMetadata {
        rollbackCount += 1
        return try await backing.rollbackSecret(
            project: project,
            environment: environment,
            name: name,
            input: input
        )
    }
}

enum FeatureBrowseTestFactory {
    static func makeDependencies(
        environment: BovedaFakeEnvironment = BovedaFakeEnvironment.seeded(),
        secretsOverride: (any SecretsRepository)? = nil,
        enrollmentService: any EnrollmentServicing = FakeEnrollmentService(),
        onCredentialInvalidated: @escaping @Sendable (CredentialInvalidationReason) async -> Void = { _ in }
    ) -> BovedaDependencies {
        BovedaDependencies(
            secrets: secretsOverride ?? environment.secrets,
            folders: environment.folders,
            projects: environment.projects,
            identities: environment.identities,
            audit: environment.audit,
            policy: environment.policy,
            status: environment.serverStatus,
            backup: environment.backup,
            authSession: environment.authSession,
            biometricGate: environment.biometricGate,
            clipboard: environment.clipboard,
            diagnostics: environment.diagnostics,
            profiles: environment.profileStore,
            cachePurger: environment.cachePurger,
            enrollmentService: enrollmentService,
            onCredentialInvalidated: onCredentialInvalidated
        )
    }

    static func makeEphemeralUserDefaults() -> (defaults: UserDefaults, suiteName: String) {
        let suiteName = "games.cafecito.boveda.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName) ?? .standard
        defaults.removePersistentDomain(forName: suiteName)
        return (defaults, suiteName)
    }
}

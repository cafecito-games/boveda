// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Complete bundle of in-memory Boveda fakes for unit tests, previews, and UI tests.
public struct BovedaFakeEnvironment: Sendable {
    public let secrets: InMemorySecretsRepository
    public let folders: InMemoryFoldersRepository
    public let projects: InMemoryProjectsRepository
    public let identities: InMemoryIdentitiesRepository
    public let audit: InMemoryAuditRepository
    public let policy: InMemoryPolicyRepository
    public let serverStatus: InMemoryServerStatusRepository
    public let backup: InMemoryBackupRepository
    public let authAPI: FakeAuthAPI
    public let authSession: FakeAuthSession
    public let biometricGate: FakeBiometricGate
    public let clipboard: FakeClipboardService
    public let diagnostics: InMemoryDiagnosticsRecorder
    public let profileStore: InMemoryServerProfileStore
    public let cachePurger: InMemoryCachePurger

    public init(
        secrets: InMemorySecretsRepository = InMemorySecretsRepository(),
        folders: InMemoryFoldersRepository = InMemoryFoldersRepository(),
        projects: InMemoryProjectsRepository = InMemoryProjectsRepository(),
        identities: InMemoryIdentitiesRepository = InMemoryIdentitiesRepository(),
        audit: InMemoryAuditRepository = InMemoryAuditRepository(),
        policy: InMemoryPolicyRepository = InMemoryPolicyRepository(),
        serverStatus: InMemoryServerStatusRepository = InMemoryServerStatusRepository(),
        backup: InMemoryBackupRepository = InMemoryBackupRepository(),
        authAPI: FakeAuthAPI = FakeAuthAPI(),
        authSession: FakeAuthSession = FakeAuthSession(),
        biometricGate: FakeBiometricGate = FakeBiometricGate(),
        clipboard: FakeClipboardService = FakeClipboardService(),
        diagnostics: InMemoryDiagnosticsRecorder = InMemoryDiagnosticsRecorder(),
        profileStore: InMemoryServerProfileStore = InMemoryServerProfileStore(),
        cachePurger: InMemoryCachePurger = InMemoryCachePurger()
    ) {
        self.secrets = secrets
        self.folders = folders
        self.projects = projects
        self.identities = identities
        self.audit = audit
        self.policy = policy
        self.serverStatus = serverStatus
        self.backup = backup
        self.authAPI = authAPI
        self.authSession = authSession
        self.biometricGate = biometricGate
        self.clipboard = clipboard
        self.diagnostics = diagnostics
        self.profileStore = profileStore
        self.cachePurger = cachePurger
    }

    /// Creates an empty fake environment with no pre-seeded vault records.
    public static func empty() -> BovedaFakeEnvironment {
        BovedaFakeEnvironment()
    }

    /// Creates a fake environment populated with realistic projects, folders, secrets, identities, and audit logs.
    public static func seeded(
        referenceDate: Date = Date(timeIntervalSince1970: 1_768_478_400)
    ) -> BovedaFakeEnvironment {
        let allowRule = Self.seededAllowRule()
        let identities = Self.seededIdentities(referenceDate: referenceDate, allowRule: allowRule)
        let deviceIdentity = identities[0]
        let profile = ServerProfile(
            name: "Production Vault",
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            identityID: deviceIdentity.id,
            clientID: deviceIdentity.id,
            createdAt: referenceDate
        )
        let whoami = WhoAmI(
            identityID: deviceIdentity.id,
            identityName: deviceIdentity.name,
            authType: .universal,
            authMethod: "universal",
            isAdmin: true,
            networkScope: deviceIdentity.networkScope,
            listener: "admin",
            expiresAt: referenceDate.addingTimeInterval(900),
            policies: deviceIdentity.policies
        )

        return BovedaFakeEnvironment(
            secrets: InMemorySecretsRepository(initialRecords: Self.seededSecrets(referenceDate: referenceDate)),
            folders: InMemoryFoldersRepository(initialFolders: Self.seededFolders()),
            projects: InMemoryProjectsRepository(initialProjects: Self.seededProjects(referenceDate: referenceDate)),
            identities: InMemoryIdentitiesRepository(initialIdentities: identities),
            audit: InMemoryAuditRepository(initialEvents: Self.seededAuditEvents(referenceDate: referenceDate)),
            policy: Self.seededPolicyRepository(allowRule: allowRule),
            serverStatus: Self.seededStatusRepository(referenceDate: referenceDate),
            authAPI: FakeAuthAPI(whoamiResponse: whoami),
            authSession: FakeAuthSession(whoamiResponse: whoami),
            profileStore: InMemoryServerProfileStore(initialProfiles: [profile], activeProfileID: profile.id)
        )
    }
}

extension BovedaFakeEnvironment {
    private static func seededAllowRule() -> PolicyRule {
        PolicyRule(
            effect: .allow,
            projects: ["platform"],
            environments: ["prod"],
            paths: ["/**"],
            actions: ["list", "read", "write", "delete"]
        )
    }

    private static func seededProjects(referenceDate: Date) -> [Project] {
        let platformProject = Project(
            slug: "platform",
            displayName: "Platform",
            description: "Core platform infrastructure",
            environments: [
                ProjectEnvironment(
                    slug: "dev",
                    description: "Development tier",
                    folders: [.root, SecretPath("/services")],
                    createdAt: referenceDate
                ),
                ProjectEnvironment(
                    slug: "prod",
                    description: "Production tier",
                    folders: [.root, SecretPath("/services"), SecretPath("/services/auth"), SecretPath("/database")],
                    createdAt: referenceDate
                ),
            ],
            createdAt: referenceDate,
            updatedAt: referenceDate
        )

        let gamesProject = Project(
            slug: "games",
            displayName: "Games",
            description: "Game backend services",
            environments: [
                ProjectEnvironment(
                    slug: "staging",
                    description: "Staging tier",
                    folders: [.root],
                    createdAt: referenceDate
                ),
                ProjectEnvironment(
                    slug: "prod",
                    description: "Production tier",
                    folders: [.root],
                    createdAt: referenceDate
                ),
            ],
            createdAt: referenceDate,
            updatedAt: referenceDate
        )
        return [platformProject, gamesProject]
    }

    private static func seededSecrets(referenceDate: Date) -> [SecretRecord] {
        let dbPasswordMeta = SecretMetadata(
            project: "platform",
            environment: "prod",
            path: SecretPath("/services/auth"),
            name: "db_password",
            version: 2,
            contentType: "text/plain",
            notes: "Rotated production database password",
            byteLength: 20,
            sha256: "8a429e3c9285c177c6baeacf7b6de3d5fb69f2dabd2e3fe6284e610196e8b06c",
            createdAt: referenceDate,
            updatedAt: referenceDate.addingTimeInterval(3600),
            createdBy: "boveda-ios-iphone",
            updatedBy: "boveda-ios-iphone"
        )
        let dbPasswordRecord = SecretRecord(
            metadata: dbPasswordMeta,
            value: SecretValue(utf8: "demo-secret-value-v2"),
            encoding: .utf8
        )

        let binaryBytes: [UInt8] = [0x00, 0xFF, 0xFE, 0x10, 0x80, 0xAB, 0xCD, 0xEF]
        let signingKeyMeta = SecretMetadata(
            project: "platform",
            environment: "prod",
            path: SecretPath("/services/auth"),
            name: "tls_ticket_key",
            version: 1,
            contentType: "application/octet-stream",
            notes: "Binary TLS session ticket key",
            byteLength: binaryBytes.count,
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            createdAt: referenceDate,
            updatedAt: referenceDate,
            createdBy: "boveda-ios-iphone",
            updatedBy: "boveda-ios-iphone"
        )
        let signingKeyRecord = SecretRecord(
            metadata: signingKeyMeta,
            value: SecretValue(bytes: binaryBytes),
            encoding: .base64
        )
        return [dbPasswordRecord, signingKeyRecord]
    }

    private static func seededFolders() -> [SeededFolder] {
        [
            SeededFolder(project: "platform", environment: "prod", folder: Folder(path: .root, secretCount: 0)),
            SeededFolder(
                project: "platform",
                environment: "prod",
                folder: Folder(path: SecretPath("/services"), secretCount: 0)
            ),
            SeededFolder(
                project: "platform",
                environment: "prod",
                folder: Folder(path: SecretPath("/services/auth"), secretCount: 2)
            ),
            SeededFolder(
                project: "platform",
                environment: "prod",
                folder: Folder(path: SecretPath("/database"), secretCount: 0)
            ),
            SeededFolder(project: "platform", environment: "dev", folder: Folder(path: .root, secretCount: 0)),
            SeededFolder(
                project: "platform",
                environment: "dev",
                folder: Folder(path: SecretPath("/services"), secretCount: 0)
            ),
        ]
    }

    private static func seededIdentities(referenceDate: Date, allowRule: PolicyRule) -> [Identity] {
        let deviceIdentity = Identity(
            id: "boveda-ios-iphone",
            name: "Christian's iPhone",
            description: "Dedicated iOS device identity",
            authType: .universal,
            isAdmin: true,
            disabled: false,
            networkScope: NetworkScope.privateOnly.rawValue,
            tokenTTLSeconds: 900,
            maxTTLSeconds: 7200,
            policies: [allowRule],
            clientSecrets: [
                ClientSecretMetadata(
                    id: "csec_seeded_01",
                    prefix: "bvd_cs_seed",
                    description: "QR enrolled device secret",
                    createdAt: referenceDate
                ),
            ],
            createdAt: referenceDate,
            updatedAt: referenceDate
        )

        let ciIdentity = Identity(
            id: "ci-github-actions",
            name: "GitHub Actions CI",
            description: "OIDC workload identity for CI",
            authType: .oidc,
            isAdmin: false,
            disabled: false,
            networkScope: NetworkScope.any.rawValue,
            policies: [
                PolicyRule(
                    effect: .allow,
                    projects: ["platform"],
                    environments: ["prod"],
                    paths: ["/services/**"],
                    actions: ["list", "read"]
                ),
            ],
            oidc: OIDCTrustConfig(
                provider: "github",
                issuer: "https://token.actions.githubusercontent.com",
                audience: "https://boveda.example.ts.net",
                claims: ["repository": ["cafecito-games/boveda"]]
            ),
            createdAt: referenceDate,
            updatedAt: referenceDate
        )
        return [deviceIdentity, ciIdentity]
    }

    private static func seededAuditEvents(referenceDate: Date) -> [AuditEvent] {
        [
            AuditEvent(
                id: "aud_seeded_01",
                timestamp: referenceDate,
                requestID: "req_seeded_001",
                actorID: "boveda-ios-iphone",
                actorName: "Christian's iPhone",
                authMethod: "universal",
                listener: "admin",
                sourceIP: "100.64.0.10",
                action: "secret.put",
                project: "platform",
                environment: "prod",
                path: "/services/auth",
                secretName: "db_password",
                outcome: "allowed"
            ),
            AuditEvent(
                id: "aud_seeded_02",
                timestamp: referenceDate.addingTimeInterval(-300),
                requestID: "req_seeded_002",
                actorID: "ci-github-actions",
                actorName: "GitHub Actions CI",
                authMethod: "oidc",
                listener: "workload",
                sourceIP: "140.82.112.1",
                action: "secret.delete",
                project: "platform",
                environment: "prod",
                path: "/services/auth",
                secretName: "db_password",
                outcome: "denied",
                errorCode: "forbidden",
                detail: "default deny: no matching allow rule"
            ),
        ]
    }

    private static func seededPolicyRepository(allowRule: PolicyRule) -> InMemoryPolicyRepository {
        InMemoryPolicyRepository(
            policyCheckResult: PolicyCheckResult(
                allowed: true,
                reason: "allowed by policy rule",
                trace: PolicyEvaluationTrace(matchedRule: allowRule)
            ),
            oidcSimulateResult: OIDCSimulateResult(
                allowed: true,
                checks: [
                    OIDCCheckResult(
                        name: "iss",
                        passed: true,
                        expected: "https://token.actions.githubusercontent.com",
                        actual: "https://token.actions.githubusercontent.com"
                    ),
                ]
            )
        )
    }

    private static func seededStatusRepository(referenceDate: Date) -> InMemoryServerStatusRepository {
        InMemoryServerStatusRepository(
            healthzResponse: ServerHealth(status: "ok", listener: "workload", version: "1.0.0-seeded"),
            readyzResponse: ServerHealth(status: "ready", listener: "workload", version: "1.0.0-seeded"),
            adminStatusResponse: AdminStatus(
                version: "1.0.0-seeded",
                storageDriver: "s3",
                storageBucket: "boveda-prod",
                storagePrefix: "vault",
                activeKEKID: "kek-v1",
                publicURL: "https://boveda.example.ts.net",
                projectCount: 2,
                environmentCount: 4,
                secretCount: 2,
                identityCount: 2,
                auditBuffered: 2,
                lastAuditFlushAt: referenceDate,
                uptimeSeconds: 86_400
            )
        )
    }
}

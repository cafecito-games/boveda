// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaAPI
import BovedaCache
import BovedaCore
import BovedaCredentials
import BovedaTestSupport
import FeatureShared
import Foundation

extension AppContainer {
    struct RuntimeBootstrap {
        let appContext: AppContext
        let profileStore: any ServerProfileStoreProtocol
        let credentialStore: (any CredentialStoreProtocol)?
        let biometricGate: any BiometricGate
        let clipboard: any ClipboardService
        let diagnostics: any DiagnosticsRecorder
        let cacheStore: BovedaCacheStore?
        let enrollmentService: any EnrollmentServicing
        let uiTestingEnvironment: BovedaFakeEnvironment?
        let isBootstrapping: Bool
        let initialProfile: ServerProfile?
        let initialDependencies: BovedaDependencies
    }

    struct LiveSessionBundle {
        let dependencies: BovedaDependencies
        let projectsRepository: any ProjectsRepository
        let transports: [BovedaTransport]
    }

    static func makeLiveRuntime() -> RuntimeBootstrap {
        let profiles = UserDefaultsServerProfileStore()
        let credentials = KeychainCredentialStore()
        let gate = LocalBiometricGate()
        let clipboardService = UIPasteboardClipboardService()
        let recorder = InMemoryDiagnosticsRecorder()
        let cache = makeCacheStore()
        let enrollment = makeLiveEnrollmentService(
            profileStore: profiles,
            credentialStore: credentials,
            diagnostics: recorder
        )
        let initialDependencies = buildUnenrolledDependencies(
            UnenrolledServices(
                profileStore: profiles,
                biometricGate: gate,
                clipboard: clipboardService,
                diagnostics: recorder,
                cachePurger: cache,
                enrollmentService: enrollment
            )
        )

        return RuntimeBootstrap(
            appContext: AppContext(),
            profileStore: profiles,
            credentialStore: credentials,
            biometricGate: gate,
            clipboard: clipboardService,
            diagnostics: recorder,
            cacheStore: cache,
            enrollmentService: enrollment,
            uiTestingEnvironment: nil,
            isBootstrapping: true,
            initialProfile: nil,
            initialDependencies: initialDependencies
        )
    }

    private static func makeLiveEnrollmentService(
        profileStore: any ServerProfileStoreProtocol,
        credentialStore: any CredentialStoreProtocol,
        diagnostics: any DiagnosticsRecorder
    ) -> LiveEnrollmentService {
        let coordinator = EnrollmentCoordinator(
            profileStore: profileStore,
            credentialStore: credentialStore,
            makeStatusRepository: { baseURL in
                RemoteBovedaClient(baseURL: baseURL, transport: BovedaTransport(diagnostics: diagnostics))
            },
            makeAuthAPI: { baseURL in
                RemoteBovedaClient(baseURL: baseURL, transport: BovedaTransport(diagnostics: diagnostics))
            }
        )
        return LiveEnrollmentService(coordinator: coordinator)
    }

    static func makeUITestingRuntime(initiallyEnrolled: Bool) -> RuntimeBootstrap {
        let fakeEnvironment = makeUITestingEnvironment()
        let suiteName = "games.cafecito.platform.boveda.uitesting.\(UUID().uuidString)"
        let isolatedDefaults = UserDefaults(suiteName: suiteName) ?? .standard
        let context = AppContext(userDefaults: isolatedDefaults)
        context.select(projectSlug: "platform", environmentSlug: "prod")

        let enrollment = UITestingEnrollmentService(environment: fakeEnvironment)
        let initialDependencies = makeUITestingDependencies(
            environment: fakeEnvironment,
            enrollmentService: enrollment,
            onCredentialInvalidated: { _ in },
            onProfileChanged: { _ in }
        )

        let initialProfile = initiallyEnrolled
            ? ServerProfile(
                name: "Production Vault",
                baseURL: URL(string: "https://boveda.example.ts.net")!,
                identityID: "boveda-ios-iphone",
                clientID: "boveda-ios-iphone"
            )
            : nil

        return RuntimeBootstrap(
            appContext: context,
            profileStore: fakeEnvironment.profileStore,
            credentialStore: nil,
            biometricGate: fakeEnvironment.biometricGate,
            clipboard: fakeEnvironment.clipboard,
            diagnostics: fakeEnvironment.diagnostics,
            cacheStore: nil,
            enrollmentService: enrollment,
            uiTestingEnvironment: fakeEnvironment,
            isBootstrapping: false,
            initialProfile: initialProfile,
            initialDependencies: initialDependencies
        )
    }

    func makeLiveSessionDependencies(
        for profile: ServerProfile,
        cacheStore: BovedaCacheStore,
        credentialStore: any CredentialStoreProtocol
    ) -> LiveSessionBundle {
        let authTransport = BovedaTransport(diagnostics: diagnostics)
        let authClient = RemoteBovedaClient(baseURL: profile.baseURL, transport: authTransport)
        let tokenStore = TokenStore(
            profileID: profile.id,
            clientID: profile.clientID,
            authAPI: authClient,
            credentialStore: credentialStore,
            cachePurger: cacheStore,
            onInvalidated: { [weak self] reason in
                await self?.handleCredentialInvalidated(reason: reason)
            }
        )

        let apiTransport = BovedaTransport(diagnostics: diagnostics)
        let remoteClient = RemoteBovedaClient(
            baseURL: profile.baseURL,
            tokenProvider: tokenStore,
            transport: apiTransport
        )
        let cachingProjects = CachingProjectsRepository(remote: remoteClient, cache: cacheStore, profileID: profile.id)

        let sessionDependencies = BovedaDependencies(
            secrets: CachingSecretsRepository(remote: remoteClient, cache: cacheStore, profileID: profile.id),
            folders: CachingFoldersRepository(remote: remoteClient, cache: cacheStore, profileID: profile.id),
            projects: cachingProjects,
            identities: remoteClient,
            audit: remoteClient,
            policy: remoteClient,
            status: remoteClient,
            backup: remoteClient,
            authSession: tokenStore,
            biometricGate: biometricGate,
            clipboard: clipboard,
            diagnostics: diagnostics,
            profiles: profileStore,
            cachePurger: cacheStore,
            enrollmentService: enrollmentService,
            onCredentialInvalidated: { [weak self] reason in
                await self?.handleCredentialInvalidated(reason: reason)
            },
            onProfileChanged: { [weak self] profileID in await self?.handleProfileChanged(profileID: profileID) }
        )

        return LiveSessionBundle(
            dependencies: sessionDependencies,
            projectsRepository: cachingProjects,
            transports: [authTransport, apiTransport]
        )
    }

    func makeUnenrolledLiveDependencies() -> BovedaDependencies {
        let fallback = BovedaFakeEnvironment.empty()
        let purger: any CachePurging = cacheStore ?? fallback.cachePurger
        return Self.buildUnenrolledDependencies(
            UnenrolledServices(
                profileStore: profileStore,
                biometricGate: biometricGate,
                clipboard: clipboard,
                diagnostics: diagnostics,
                cachePurger: purger,
                enrollmentService: enrollmentService
            )
        )
    }

    private struct UnenrolledServices {
        let profileStore: any ServerProfileStoreProtocol
        let biometricGate: any BiometricGate
        let clipboard: any ClipboardService
        let diagnostics: any DiagnosticsRecorder
        let cachePurger: any CachePurging
        let enrollmentService: any EnrollmentServicing
    }

    private static func buildUnenrolledDependencies(_ services: UnenrolledServices) -> BovedaDependencies {
        let fallback = BovedaFakeEnvironment.empty()
        return BovedaDependencies(
            secrets: fallback.secrets,
            folders: fallback.folders,
            projects: fallback.projects,
            identities: fallback.identities,
            audit: fallback.audit,
            policy: fallback.policy,
            status: fallback.serverStatus,
            backup: fallback.backup,
            authSession: fallback.authSession,
            biometricGate: services.biometricGate,
            clipboard: services.clipboard,
            diagnostics: services.diagnostics,
            profiles: services.profileStore,
            cachePurger: services.cachePurger,
            enrollmentService: services.enrollmentService
        )
    }

    static func makeUITestingDependencies(
        environment: BovedaFakeEnvironment,
        enrollmentService: any EnrollmentServicing,
        onCredentialInvalidated: @escaping @Sendable (CredentialInvalidationReason) async -> Void,
        onProfileChanged: @escaping @Sendable (UUID?) async -> Void
    ) -> BovedaDependencies {
        BovedaDependencies(
            secrets: environment.secrets,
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
            onCredentialInvalidated: onCredentialInvalidated,
            onProfileChanged: onProfileChanged
        )
    }

    private static func makeCacheStore() -> BovedaCacheStore {
        if let persistent = try? BovedaCacheStore.persistent() {
            return persistent
        }
        do {
            return try BovedaCacheStore.inMemory()
        } catch {
            fatalError("Failed to initialize Boveda metadata cache store: \(error)")
        }
    }

    private static func makeUITestingEnvironment() -> BovedaFakeEnvironment {
        let referenceDate = Date(timeIntervalSince1970: 1_768_478_400)
        let environment = BovedaFakeEnvironment.seeded(referenceDate: referenceDate)
        let seededSecrets = InMemorySecretsRepository(
            initialRecords: makeUITestingSecrets(referenceDate: referenceDate)
        )

        return BovedaFakeEnvironment(
            secrets: seededSecrets,
            folders: environment.folders,
            projects: environment.projects,
            identities: environment.identities,
            audit: environment.audit,
            policy: environment.policy,
            serverStatus: environment.serverStatus,
            backup: environment.backup,
            authAPI: environment.authAPI,
            authSession: environment.authSession,
            biometricGate: FakeBiometricGate(),
            clipboard: FakeClipboardService(),
            diagnostics: environment.diagnostics,
            profileStore: environment.profileStore,
            cachePurger: environment.cachePurger
        )
    }

    private static func makeUITestingSecrets(referenceDate: Date) -> [SecretRecord] {
        let rootSecret = SecretRecord(
            metadata: SecretMetadata(
                project: "platform",
                environment: "prod",
                path: .root,
                name: "DATABASE_URL",
                version: 3,
                contentType: "text/plain",
                notes: "Primary production database connection string",
                byteLength: 55,
                sha256: "9f2c4ab1c2d3e4f5061728394a5b6c7d8e9f0a1b2c3d4e5f6071829338e7d05c",
                createdAt: referenceDate,
                updatedAt: referenceDate.addingTimeInterval(7_200),
                createdBy: "boveda-ios-iphone",
                updatedBy: "boveda-ios-iphone"
            ),
            value: SecretValue(utf8: "postgres://boveda:smoke-test-secret@db.internal:5432/db"),
            encoding: .utf8
        )

        let nestedSecret = SecretRecord(
            metadata: SecretMetadata(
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
                updatedAt: referenceDate.addingTimeInterval(3_600),
                createdBy: "boveda-ios-iphone",
                updatedBy: "boveda-ios-iphone"
            ),
            value: SecretValue(utf8: "demo-secret-value-v2"),
            encoding: .utf8
        )
        return [rootSecret, nestedSecret]
    }
}

// MARK: - Enrollment Bridges

private nonisolated struct LiveEnrollmentService: EnrollmentServicing {
    let coordinator: EnrollmentCoordinator

    func verify(payload: EnrollmentPayload) async throws -> EnrollmentVerification {
        let preview = try await coordinator.verify(payload: payload)
        return EnrollmentVerification(health: preview.health, whoami: preview.whoami)
    }

    func completeEnrollment(payload: EnrollmentPayload) async throws -> ServerProfile {
        try await coordinator.completeEnrollment(payload: payload, setActive: true)
    }
}

private nonisolated struct UITestingEnrollmentService: EnrollmentServicing {
    let environment: BovedaFakeEnvironment

    func verify(payload: EnrollmentPayload) async throws -> EnrollmentVerification {
        let health = try await environment.serverStatus.healthz()
        let baseWhoAmI = try await environment.authSession.whoami()
        let whoami = WhoAmI(
            identityID: payload.identityID,
            identityName: payload.name,
            authType: .universal,
            authMethod: "universal",
            isAdmin: baseWhoAmI.isAdmin,
            networkScope: baseWhoAmI.networkScope,
            listener: baseWhoAmI.listener,
            expiresAt: baseWhoAmI.expiresAt,
            policies: baseWhoAmI.policies
        )
        return EnrollmentVerification(health: health, whoami: whoami)
    }

    func completeEnrollment(payload: EnrollmentPayload) async throws -> ServerProfile {
        let profile = ServerProfile(
            name: payload.name,
            baseURL: payload.baseURL,
            identityID: payload.identityID,
            clientID: payload.clientID
        )
        try await environment.profileStore.saveProfile(profile, setActive: true)
        return profile
    }
}

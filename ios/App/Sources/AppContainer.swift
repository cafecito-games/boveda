// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaAPI
import BovedaCache
import BovedaCore
import BovedaCredentials
import BovedaTestSupport
import FeatureShared
import Foundation
import Observation

/// Composition root wiring Boveda repositories, credentials, metadata cache, and session state.
///
/// Rekey and restore are intentionally absent so no code path in the mobile app can reach them.
@Observable
final class AppContainer {
    static let uiTestingArgument = "--ui-testing"
    static let uiTestingEnrolledArgument = "--ui-testing-enrolled"

    let appContext: AppContext
    private(set) var dependencies: BovedaDependencies
    private(set) var activeProfile: ServerProfile?
    private(set) var isBootstrapping: Bool
    private(set) var sessionGeneration = UUID()

    var needsReEnrollment = false
    var reEnrollmentReason: CredentialInvalidationReason?
    var reEnrollmentMessage: String?
    var isShowingAddServerSheet = false

    let isUITesting: Bool
    let isUITestingEnrolled: Bool
    let profileStore: any ServerProfileStoreProtocol
    let credentialStore: (any CredentialStoreProtocol)?
    let biometricGate: any BiometricGate
    let clipboard: any ClipboardService
    let diagnostics: any DiagnosticsRecorder
    let cacheStore: BovedaCacheStore?
    let enrollmentService: any EnrollmentServicing
    let uiTestingEnvironment: BovedaFakeEnvironment?

    var activeTransports: [BovedaTransport] = []
    private var knownProfileIDs: Set<UUID> = []
    private var hasBootstrapped = false

    init(arguments: [String] = ProcessInfo.processInfo.arguments) {
        let uiTesting = arguments.contains(Self.uiTestingArgument)
        let uiTestingEnrolled = arguments.contains(Self.uiTestingEnrolledArgument)
        self.isUITesting = uiTesting
        self.isUITestingEnrolled = uiTestingEnrolled

        let runtime = uiTesting
            ? Self.makeUITestingRuntime(initiallyEnrolled: uiTestingEnrolled)
            : Self.makeLiveRuntime()

        self.uiTestingEnvironment = runtime.uiTestingEnvironment
        self.appContext = runtime.appContext
        self.profileStore = runtime.profileStore
        self.credentialStore = runtime.credentialStore
        self.biometricGate = runtime.biometricGate
        self.clipboard = runtime.clipboard
        self.diagnostics = runtime.diagnostics
        self.cacheStore = runtime.cacheStore
        self.enrollmentService = runtime.enrollmentService
        self.isBootstrapping = runtime.isBootstrapping
        self.activeProfile = runtime.initialProfile
        self.dependencies = runtime.initialDependencies

        if uiTesting, let fakeEnvironment = runtime.uiTestingEnvironment {
            self.dependencies = Self.makeUITestingDependencies(
                environment: fakeEnvironment,
                enrollmentService: runtime.enrollmentService,
                onCredentialInvalidated: { [weak self] reason in
                    await self?.handleCredentialInvalidated(reason: reason)
                },
                onProfileChanged: { [weak self] profileID in
                    await self?.handleProfileChanged(profileID: profileID)
                }
            )
        }
    }

    /// Loads the persisted active profile (or initial UI-testing data) on app launch.
    func bootstrap() async {
        guard !hasBootstrapped else { return }
        hasBootstrapped = true

        if isUITesting {
            await bootstrapUITesting()
            return
        }

        defer { isBootstrapping = false }

        do {
            let savedProfiles = try await profileStore.listProfiles()
            knownProfileIDs = Set(savedProfiles.map(\.id))
            let current = try await profileStore.activeProfile()
            await applyActiveProfile(current)
        } catch {
            activeProfile = nil
        }
    }

    /// Activates a newly enrolled profile from either initial onboarding or Settings.
    func handleEnrolled(_ profile: ServerProfile) async {
        isShowingAddServerSheet = false
        needsReEnrollment = false
        reEnrollmentReason = nil
        reEnrollmentMessage = nil
        knownProfileIDs.insert(profile.id)

        if isUITesting {
            activeProfile = profile
            sessionGeneration = UUID()
            await appContext.loadProjects(using: dependencies.projects)
            return
        }

        await applyActiveProfile(profile)
    }

    /// Routes the user cleanly to re-enrollment with the specific invalidation reason.
    func handleCredentialInvalidated(reason: CredentialInvalidationReason) async {
        await cleanupRemovedProfileCredentials()
        let current = try? await profileStore.activeProfile()
        activeProfile = current
        needsReEnrollment = true
        reEnrollmentReason = reason
        reEnrollmentMessage = reason.userMessage
        appContext.reset()

        if !isUITesting, current == nil {
            invalidateActiveTransports()
            dependencies = makeUnenrolledLiveDependencies()
        }
        sessionGeneration = UUID()
    }

    /// Rebuilds the active session stack whenever the user switches or removes a server profile.
    func handleProfileChanged(profileID: UUID?) async {
        await cleanupRemovedProfileCredentials()

        if isUITesting {
            await handleUITestingProfileChanged()
            return
        }

        let current: ServerProfile?
        if let profileID {
            let profiles = (try? await profileStore.listProfiles()) ?? []
            if let matched = profiles.first(where: { $0.id == profileID }) {
                current = matched
            } else {
                current = try? await profileStore.activeProfile()
            }
        } else {
            current = try? await profileStore.activeProfile()
        }

        needsReEnrollment = false
        reEnrollmentReason = nil
        reEnrollmentMessage = nil
        await applyActiveProfile(current)
    }

    func applyActiveProfile(_ profile: ServerProfile?) async {
        invalidateActiveTransports()
        activeProfile = profile

        guard let profile, let cacheStore, let credentialStore else {
            appContext.reset()
            dependencies = makeUnenrolledLiveDependencies()
            sessionGeneration = UUID()
            return
        }

        let liveSession = makeLiveSessionDependencies(
            for: profile,
            cacheStore: cacheStore,
            credentialStore: credentialStore
        )
        activeTransports = liveSession.transports
        dependencies = liveSession.dependencies
        sessionGeneration = UUID()
        await appContext.loadProjects(using: liveSession.projectsRepository)
    }

    private func bootstrapUITesting() async {
        if let fakeEnvironment = uiTestingEnvironment {
            if isUITestingEnrolled {
                activeProfile = try? await fakeEnvironment.profileStore.activeProfile()
                await appContext.loadProjects(using: dependencies.projects)
            } else {
                if let seeded = try? await fakeEnvironment.profileStore.activeProfile() {
                    try? await fakeEnvironment.profileStore.removeProfile(id: seeded.id)
                }
                activeProfile = nil
            }
        }
        isBootstrapping = false
    }

    private func handleUITestingProfileChanged() async {
        activeProfile = try? await profileStore.activeProfile()
        if activeProfile != nil {
            needsReEnrollment = false
            reEnrollmentReason = nil
            reEnrollmentMessage = nil
            await appContext.loadProjects(using: dependencies.projects)
        } else {
            appContext.reset()
        }
        sessionGeneration = UUID()
    }

    private func invalidateActiveTransports() {
        for transport in activeTransports {
            transport.invalidate()
        }
        activeTransports.removeAll()
    }

    private func cleanupRemovedProfileCredentials() async {
        guard let credentialStore else { return }
        let remaining = (try? await profileStore.listProfiles()) ?? []
        let remainingIDs = Set(remaining.map(\.id))
        let removedIDs = knownProfileIDs.subtracting(remainingIDs)
        for removedID in removedIDs {
            try? await credentialStore.deleteClientSecret(forProfileID: removedID)
        }
        knownProfileIDs = remainingIDs
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation

/// View model powering `SettingsHomeView`, `IdentityPoliciesView`, and `DiagnosticsView`.
@Observable
public final class SettingsViewModel {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext
    private let nowProvider: () -> Date

    public private(set) var profiles: [ServerProfile] = []
    public private(set) var activeProfile: ServerProfile?
    public private(set) var whoami: WhoAmI?
    public private(set) var authState: AuthState = .unauthenticated
    public private(set) var healthz: ServerHealth?
    public private(set) var readyz: ServerHealth?
    public private(set) var adminStatus: AdminStatus?
    public private(set) var adminStatusDeniedReason: String?
    public private(set) var diagnostics: [RequestDiagnostic] = []

    public private(set) var isLoading = false
    public private(set) var isMutating = false
    public private(set) var policyDeniedReason: String?
    public private(set) var isOffline = false
    public private(set) var errorMessage: String?
    public private(set) var statusBannerMessage: String?

    public init(
        dependencies: BovedaDependencies,
        appContext: AppContext,
        nowProvider: @escaping () -> Date = { Date() }
    ) {
        self.dependencies = dependencies
        self.appContext = appContext
        self.nowProvider = nowProvider
    }

    public var tokenExpiresAt: Date? {
        if case .authenticated(_, _, let expiresAt, _) = authState {
            return expiresAt
        }
        return whoami?.expiresAt
    }

    public var tokenMaxExpiresAt: Date? {
        if case .authenticated(_, _, _, let maxExpiresAt) = authState {
            return maxExpiresAt
        }
        return nil
    }

    public var isServerHealthy: Bool {
        guard let status = healthz?.status.lowercased() else { return false }
        return status == "ok" || status == "healthy"
    }

    public var isServerReady: Bool {
        guard let status = readyz?.status.lowercased() else { return false }
        return status == "ready" || status == "ok"
    }

    public func tokenExpirySummary(referenceDate: Date? = nil) -> String {
        guard let expiresAt = tokenExpiresAt else {
            return "No active token"
        }
        let now = referenceDate ?? nowProvider()
        let remaining = expiresAt.timeIntervalSince(now)
        if remaining <= 0 {
            return "Expired (renews on next request)"
        }
        return "expires in \(Self.formatDuration(seconds: Int(remaining)))"
    }

    public func maxExpirySummary(referenceDate: Date? = nil) -> String? {
        guard let maxExpiresAt = tokenMaxExpiresAt else {
            return nil
        }
        let now = referenceDate ?? nowProvider()
        let remaining = maxExpiresAt.timeIntervalSince(now)
        if remaining <= 0 {
            return "Re-login required on next request"
        }
        return "renews until \(Self.formatDuration(seconds: Int(remaining))) ceiling"
    }

    public func loadAll() async {
        isLoading = true
        errorMessage = nil
        policyDeniedReason = nil
        defer { isLoading = false }

        await loadProfiles()
        await loadIdentityAndPolicies()
        await loadServerStatus()
        await loadDiagnostics()
    }

    public func loadProfiles() async {
        do {
            profiles = try await dependencies.profiles.listProfiles()
            activeProfile = try await dependencies.profiles.activeProfile()
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func loadIdentityAndPolicies() async {
        authState = await dependencies.authSession.authState()
        do {
            whoami = try await dependencies.authSession.whoami()
            isOffline = false
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func loadServerStatus() async {
        adminStatusDeniedReason = nil

        do {
            healthz = try await dependencies.status.healthz()
            readyz = try await dependencies.status.readyz()
            isOffline = false
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }

        do {
            adminStatus = try await dependencies.status.adminStatus()
        } catch let error as BovedaError {
            switch error {
            case .forbidden(let reason):
                adminStatus = nil
                adminStatusDeniedReason = reason.isEmpty ? "Admin status restricted by policy." : reason
            case .networkUnavailable, .offlineReadOnly:
                isOffline = true
                appContext.isOffline = true
            default:
                adminStatus = nil
            }
        } catch {
            adminStatus = nil
        }
    }

    public func loadDiagnostics(limit: Int = 100) async {
        diagnostics = await dependencies.diagnostics.recentDiagnostics(limit: limit)
    }

    public func switchProfile(to profileID: UUID) async {
        isMutating = true
        errorMessage = nil
        defer { isMutating = false }

        do {
            try await dependencies.profiles.setActiveProfile(id: profileID)
            activeProfile = try await dependencies.profiles.activeProfile()
            profiles = try await dependencies.profiles.listProfiles()
            await dependencies.onProfileChanged(profileID)
            await loadIdentityAndPolicies()
            await loadServerStatus()
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Removes an enrolled server profile behind biometric authentication and purges its local metadata cache.
    public func removeProfile(_ profile: ServerProfile) async throws {
        isMutating = true
        errorMessage = nil
        defer { isMutating = false }

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Authenticate to remove server \(profile.name) and wipe cached metadata"
            )
            try await dependencies.profiles.removeProfile(id: profile.id)
            try await dependencies.cachePurger.purge(profileID: profile.id)
            profiles = try await dependencies.profiles.listProfiles()
            activeProfile = try await dependencies.profiles.activeProfile()
            if activeProfile == nil {
                appContext.reset()
            }
            await dependencies.onProfileChanged(activeProfile?.id)
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Purges all cached metadata without revoking credentials.
    public func clearMetadataCache() async throws {
        isMutating = true
        errorMessage = nil
        defer { isMutating = false }

        do {
            try await dependencies.cachePurger.purgeAll()
            statusBannerMessage = "Metadata cache cleared."
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Biometric-gated device revocation: revokes the live token, purges all cached metadata,
    /// removes the active server profile, resets app context, and notifies credential invalidation.
    public func revokeThisDevice() async throws {
        isMutating = true
        errorMessage = nil
        defer { isMutating = false }

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Authenticate to revoke this device and wipe local credentials"
            )
            try await dependencies.authSession.revokeCurrentToken()
            try await dependencies.cachePurger.purgeAll()
            if let currentProfile = try await dependencies.profiles.activeProfile() {
                try await dependencies.profiles.removeProfile(id: currentProfile.id)
            }
            profiles = try await dependencies.profiles.listProfiles()
            activeProfile = try await dependencies.profiles.activeProfile()
            whoami = nil
            authState = .unauthenticated
            appContext.reset()
            await dependencies.onCredentialInvalidated(.deviceRevoked)
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    public func clearDiagnostics() async {
        await dependencies.diagnostics.clear()
        diagnostics = []
    }
}

public extension SettingsViewModel {
    /// Formats recent diagnostics containing ONLY request IDs, HTTP methods, paths, status codes,
    /// latencies, and timestamps — never tokens or secret values.
    func formattedDiagnosticsSummary() -> String {
        guard !diagnostics.isEmpty else {
            return "Boveda Diagnostics: no recorded requests."
        }

        let lines = diagnostics.map { entry in
            let timestamp = entry.timestamp.formatted(.iso8601)
            let statusText = entry.statusCode.map(String.init) ?? "ERR"
            let latencyText = String(format: "%.1fms", entry.durationMilliseconds)
            let requestIDText = entry.requestID ?? "-"
            let errorSuffix = entry.errorCode.map { " error=\($0)" } ?? ""
            return "\(timestamp) \(entry.method) \(entry.path) status=\(statusText) "
                + "latency=\(latencyText) request_id=\(requestIDText)\(errorSuffix)"
        }
        return (["Boveda Diagnostics (request IDs and timings only):"] + lines).joined(separator: "\n")
    }

    func copyDiagnosticsSummary() async {
        await dependencies.clipboard.copyText(formattedDiagnosticsSummary())
        statusBannerMessage = "Diagnostics summary copied."
    }

    static func formatDuration(seconds: Int) -> String {
        let clamped = max(0, seconds)
        let hours = clamped / 3_600
        let minutes = (clamped % 3_600) / 60
        let remainingSeconds = clamped % 60
        if hours > 0 {
            return "\(hours)h \(minutes)m"
        }
        if minutes > 0 {
            return "\(minutes)m"
        }
        return "\(remainingSeconds)s"
    }
}

private extension SettingsViewModel {
    func handleError(_ error: BovedaError) {
        switch error {
        case .forbidden(let reason):
            policyDeniedReason = reason.isEmpty ? "Access denied by vault policy." : reason
        case .networkUnavailable, .offlineReadOnly:
            isOffline = true
            appContext.isOffline = true
        case .credentialInvalidated(let reason):
            errorMessage = error.localizedDescription
            Task { await dependencies.onCredentialInvalidated(reason) }
        default:
            errorMessage = error.localizedDescription
        }
    }
}

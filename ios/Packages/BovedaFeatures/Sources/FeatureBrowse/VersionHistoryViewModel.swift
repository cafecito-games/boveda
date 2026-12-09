// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation

/// View model managing secret version history listing and biometric-gated rollback.
@Observable
public final class VersionHistoryViewModel {
    private let dependencies: BovedaDependencies
    public let appContext: AppContext
    public let project: String
    public let environment: String
    public let path: SecretPath
    public let secretName: String

    public private(set) var currentVersion: Int
    public private(set) var versions: [SecretVersion]
    public private(set) var isLoading: Bool
    public private(set) var lastRolledBackMetadata: SecretMetadata?
    public var errorMessage: String?
    public var policyDeniedReason: String?

    public init(
        metadata: SecretMetadata,
        dependencies: BovedaDependencies,
        appContext: AppContext
    ) {
        self.project = metadata.project
        self.environment = metadata.environment
        self.path = metadata.path
        self.secretName = metadata.name
        self.currentVersion = metadata.version
        self.dependencies = dependencies
        self.appContext = appContext
        self.versions = []
        self.isLoading = false
    }

    public var isOffline: Bool {
        appContext.isOffline
    }

    /// Loads version history metadata without fetching historical plaintext values.
    public func loadVersions() async {
        isLoading = true
        clearErrors()
        defer { isLoading = false }

        do {
            let list = try await dependencies.secrets.listSecretVersions(
                project: project,
                environment: environment,
                path: path,
                name: secretName,
                includeValues: false
            )
            currentVersion = list.currentVersion
            versions = list.versions.sorted { $0.version > $1.version }
        } catch let error as BovedaError {
            await handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Rolls the secret back to `targetVersion` after requiring explicit biometric authentication.
    @discardableResult
    public func rollback(to targetVersion: Int, notes: String? = nil) async throws -> SecretMetadata {
        clearErrors()

        guard !appContext.isOffline else {
            throw BovedaError.offlineReadOnly
        }
        guard targetVersion != currentVersion else {
            throw BovedaError.invalidInput(message: "Version \(targetVersion) is already the current version.")
        }

        try await dependencies.biometricGate.authenticate(
            reason: "Roll back \(secretName) to version \(targetVersion)"
        )

        do {
            let updated = try await dependencies.secrets.rollbackSecret(
                project: project,
                environment: environment,
                name: secretName,
                input: RollbackSecretInput(
                    path: path,
                    targetVersion: targetVersion,
                    notes: notes
                )
            )
            lastRolledBackMetadata = updated
            await loadVersions()
            return updated
        } catch let error as BovedaError {
            await handleError(error)
            throw error
        }
    }

    private func clearErrors() {
        errorMessage = nil
        policyDeniedReason = nil
    }

    private func handleError(_ error: BovedaError) async {
        switch error {
        case .forbidden(let reason):
            policyDeniedReason = reason
        case .credentialInvalidated(let reason):
            errorMessage = error.localizedDescription
            await dependencies.onCredentialInvalidated(reason)
        case .networkUnavailable, .offlineReadOnly:
            appContext.isOffline = true
            errorMessage = error.localizedDescription
        default:
            errorMessage = error.localizedDescription
        }
    }
}

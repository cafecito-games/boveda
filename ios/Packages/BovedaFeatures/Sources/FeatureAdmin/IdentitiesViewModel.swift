// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation
import SwiftUI

/// Auth-type filter for the identities directory.
public enum IdentityAuthFilter: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable {
    case all
    case universal
    case oidc
    case admin

    public var id: String {
        rawValue
    }

    public var label: String {
        switch self {
        case .all:
            return "All"
        case .universal:
            return "Universal"
        case .oidc:
            return "OIDC"
        case .admin:
            return "Admin"
        }
    }
}

/// View model managing Boveda identities, token revocation, and biometric-gated client secret minting.
@Observable
public final class IdentitiesViewModel {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    public private(set) var identities: [Identity] = []
    public var authFilter: IdentityAuthFilter = .all
    public private(set) var selectedIdentity: Identity?
    public private(set) var mintedClientSecret: MintedClientSecret?
    public private(set) var isLoading = false
    public private(set) var isSaving = false
    public private(set) var policyDeniedReason: String?
    public private(set) var isOffline = false
    public private(set) var errorMessage: String?

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
    }

    public var filteredIdentities: [Identity] {
        switch authFilter {
        case .all:
            return identities
        case .universal:
            return identities.filter { $0.authType == .universal }
        case .oidc:
            return identities.filter { $0.authType == .oidc }
        case .admin:
            return identities.filter { $0.authType == .admin || $0.isAdmin }
        }
    }

    public func loadIdentities() async {
        isLoading = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isLoading = false }

        do {
            identities = try await dependencies.identities.listIdentities()
            isOffline = false
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func loadIdentity(id: String) async {
        isLoading = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isLoading = false }

        do {
            let loaded = try await dependencies.identities.getIdentity(id: id)
            selectedIdentity = loaded
            updateLocalIdentityCache(loaded)
            isOffline = false
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    @discardableResult
    public func createIdentity(_ input: CreateIdentityInput) async throws -> Identity {
        let trimmedName = input.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            let error = BovedaError.invalidInput(message: "Identity name is required.")
            errorMessage = error.localizedDescription
            throw error
        }

        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        do {
            let created = try await dependencies.identities.createIdentity(input)
            identities = try await dependencies.identities.listIdentities()
            return created
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    @discardableResult
    public func updateIdentity(id: String, input: UpdateIdentityInput) async throws -> Identity {
        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        do {
            let updated = try await dependencies.identities.updateIdentity(id: id, input: input)
            selectedIdentity = updated
            updateLocalIdentityCache(updated)
            return updated
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Permanently deletes an identity behind biometric authentication.
    public func deleteIdentity(id: String) async throws {
        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Authenticate to delete identity \(id)"
            )
            try await dependencies.identities.deleteIdentity(id: id)
            if selectedIdentity?.id == id {
                selectedIdentity = nil
            }
            identities = try await dependencies.identities.listIdentities()
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Revokes all active access tokens for an identity behind biometric authentication.
    public func revokeIdentityTokens(id: String) async throws {
        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Authenticate to revoke all active tokens for \(id)"
            )
            try await dependencies.identities.revokeIdentityTokens(identityID: id)
            let refreshed = try await dependencies.identities.getIdentity(id: id)
            selectedIdentity = refreshed
            updateLocalIdentityCache(refreshed)
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Mints a new client secret behind biometric authentication and holds it in memory for reveal-once display.
    @discardableResult
    public func mintClientSecret(
        identityID: String,
        description: String?,
        expiresAt: Date? = nil
    ) async throws -> MintedClientSecret {
        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        let cleanedDescription = description?.trimmingCharacters(in: .whitespacesAndNewlines)
        let input = CreateClientSecretInput(
            description: (cleanedDescription?.isEmpty == false) ? cleanedDescription : nil,
            expiresAt: expiresAt
        )

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Authenticate to mint a new client secret for \(identityID)"
            )
            let minted = try await dependencies.identities.createClientSecret(
                identityID: identityID,
                input: input
            )
            mintedClientSecret = minted
            let refreshed = try await dependencies.identities.getIdentity(id: identityID)
            selectedIdentity = refreshed
            updateLocalIdentityCache(refreshed)
            return minted
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Revokes an existing client secret behind biometric authentication.
    public func revokeClientSecret(identityID: String, secretID: String) async throws {
        isSaving = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSaving = false }

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Authenticate to revoke client secret \(secretID)"
            )
            try await dependencies.identities.revokeClientSecret(
                identityID: identityID,
                secretID: secretID
            )
            let refreshed = try await dependencies.identities.getIdentity(id: identityID)
            selectedIdentity = refreshed
            updateLocalIdentityCache(refreshed)
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Discards the reveal-once minted client secret from memory.
    public func clearMintedClientSecret() {
        mintedClientSecret = nil
    }

    /// Automatically clears any in-memory minted client secret whenever the scene leaves `.active`.
    public func handleScenePhaseChange(_ phase: ScenePhase) {
        if phase != .active {
            clearMintedClientSecret()
        }
    }

    private func updateLocalIdentityCache(_ updated: Identity) {
        if let index = identities.firstIndex(where: { $0.id == updated.id }) {
            identities[index] = updated
        } else {
            identities.append(updated)
            identities.sort { $0.id < $1.id }
        }
    }

    private func handleError(_ error: BovedaError) {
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

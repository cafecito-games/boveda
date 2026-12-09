// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation
import SwiftUI

/// View model managing masked-by-default secret display, biometric-gated reveal with auto-hide,
/// `scenePhase` clearing, binary/base64 handling, expiring clipboard copy, and deletion.
@Observable
public final class SecretDetailViewModel {
    private let dependencies: BovedaDependencies
    public let appContext: AppContext
    public let autoHideDurationSeconds: Int
    public let clipboardExpirationSeconds: TimeInterval

    public private(set) var metadata: SecretMetadata
    public private(set) var revealedValue: SecretValue?
    public private(set) var revealedEncoding: SecretEncoding?
    public private(set) var remainingAutoHideSeconds: Int
    public private(set) var isRevealing: Bool
    public private(set) var copyConfirmationMessage: String?
    public var errorMessage: String?
    public var policyDeniedReason: String?

    private var autoHideTask: Task<Void, Never>?
    private var copyConfirmationTask: Task<Void, Never>?

    public init(
        metadata: SecretMetadata,
        dependencies: BovedaDependencies,
        appContext: AppContext,
        autoHideDurationSeconds: Int = 30,
        clipboardExpirationSeconds: TimeInterval = 60
    ) {
        self.metadata = metadata
        self.dependencies = dependencies
        self.appContext = appContext
        self.autoHideDurationSeconds = max(1, autoHideDurationSeconds)
        self.clipboardExpirationSeconds = max(1, clipboardExpirationSeconds)
        self.revealedValue = nil
        self.revealedEncoding = nil
        self.remainingAutoHideSeconds = 0
        self.isRevealing = false
    }

    public var isOffline: Bool {
        appContext.isOffline
    }

    public var isRevealed: Bool {
        revealedValue != nil
    }

    /// Returns `true` when the revealed value is binary or explicitly base64-encoded.
    public var isBinaryValue: Bool {
        guard let revealedValue else {
            return false
        }
        return revealedEncoding == .base64 || !revealedValue.isUTF8
    }

    /// Returns decoded UTF-8 text ONLY when revealed and not binary; binary secrets return `nil`
    /// so raw garbled bytes are never rendered as text.
    public var revealedUTF8Text: String? {
        guard let revealedValue, !isBinaryValue else {
            return nil
        }
        return revealedValue.withUTF8Plaintext { $0 }
    }

    /// Byte count of the revealed value (or cached metadata byte length while masked).
    public var displayedByteCount: Int {
        revealedValue?.byteCount ?? metadata.byteLength
    }

    /// Formatted `m:ss` auto-hide countdown string for the revealed banner.
    public var formattedCountdown: String {
        let minutes = remainingAutoHideSeconds / 60
        let seconds = remainingAutoHideSeconds % 60
        return String(format: "%d:%02d", minutes, seconds)
    }

    /// Authenticates biometrically, fetches the live secret value, and starts the auto-hide timer.
    public func reveal() async {
        guard !isRevealing else {
            return
        }
        clearErrors()

        guard !appContext.isOffline else {
            errorMessage = "Secret values require a live connection and cannot be revealed while offline."
            return
        }

        isRevealing = true
        defer { isRevealing = false }

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Reveal secret \(metadata.name)"
            )
            let record = try await dependencies.secrets.getSecret(
                project: metadata.project,
                environment: metadata.environment,
                path: metadata.path,
                name: metadata.name,
                version: nil
            )
            metadata = record.metadata
            revealedValue = record.value
            revealedEncoding = record.encoding ?? record.value?.preferredEncoding
            if revealedValue != nil {
                startAutoHideCountdown()
            }
        } catch let error as BovedaError {
            await handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Immediately clears any revealed value from memory and cancels the auto-hide timer.
    public func clearRevealedValue() {
        autoHideTask?.cancel()
        autoHideTask = nil
        revealedValue = nil
        revealedEncoding = nil
        remainingAutoHideSeconds = 0
    }

    /// Clears revealed secret values whenever the app leaves the `.active` scene phase.
    public func handleScenePhaseChange(_ phase: ScenePhase) {
        if phase != .active {
            clearRevealedValue()
        }
    }

    /// Copies the currently revealed value using the local-only expiring clipboard service.
    public func copyRevealedValue() async {
        guard let value = revealedValue else {
            return
        }
        await dependencies.clipboard.copySensitive(value, expiresAfter: clipboardExpirationSeconds)
        let expirySeconds = Int(clipboardExpirationSeconds)
        copyConfirmationMessage = "Copied · clears in \(expirySeconds)s · this device only"

        copyConfirmationTask?.cancel()
        copyConfirmationTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard !Task.isCancelled else {
                return
            }
            self?.copyConfirmationMessage = nil
        }
    }

    /// Applies updated metadata after editing or rolling back and clears any stale revealed value.
    public func updateMetadata(_ updated: SecretMetadata) {
        metadata = updated
        clearRevealedValue()
    }

    /// Switches to a different secret (for example when iPad split-view detail selection changes),
    /// clearing any revealed value, copy confirmation, and error state.
    public func replaceSecret(_ nextMetadata: SecretMetadata) {
        metadata = nextMetadata
        clearRevealedValue()
        copyConfirmationTask?.cancel()
        copyConfirmationTask = nil
        copyConfirmationMessage = nil
        clearErrors()
    }

    /// Deletes this secret after requiring biometric authentication.
    public func deleteSecret() async throws {
        clearErrors()
        guard !appContext.isOffline else {
            throw BovedaError.offlineReadOnly
        }

        try await dependencies.biometricGate.authenticate(
            reason: "Delete secret \(metadata.name)"
        )

        do {
            try await dependencies.secrets.deleteSecret(
                project: metadata.project,
                environment: metadata.environment,
                path: metadata.path,
                name: metadata.name
            )
            clearRevealedValue()
        } catch let error as BovedaError {
            await handleError(error)
            throw error
        }
    }

    private func startAutoHideCountdown() {
        autoHideTask?.cancel()
        remainingAutoHideSeconds = autoHideDurationSeconds

        autoHideTask = Task { [weak self] in
            while let self, !Task.isCancelled, self.remainingAutoHideSeconds > 0 {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled else {
                    return
                }
                self.remainingAutoHideSeconds -= 1
            }
            guard let self, !Task.isCancelled else {
                return
            }
            self.clearRevealedValue()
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

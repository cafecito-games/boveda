// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation

/// Creation or edit mode for `SecretEditorViewModel`.
public enum SecretEditorMode: Equatable, Sendable {
    case create(initialPath: SecretPath)
    case edit(existing: SecretMetadata)
}

/// Captured state of a `409 Conflict` write rejection showing the latest server state alongside the pending edit.
public struct WriteConflictState: Equatable, Sendable {
    public let expectedVersion: Int
    public let serverCurrentVersion: Int?
    public let latestServerMetadata: SecretMetadata?
    public let pendingByteCount: Int
    public let pendingEncoding: SecretEncoding
    public let pendingContentType: String?
    public let pendingNotes: String?

    public init(
        expectedVersion: Int,
        serverCurrentVersion: Int?,
        latestServerMetadata: SecretMetadata?,
        pendingByteCount: Int,
        pendingEncoding: SecretEncoding,
        pendingContentType: String?,
        pendingNotes: String?
    ) {
        self.expectedVersion = expectedVersion
        self.serverCurrentVersion = serverCurrentVersion
        self.latestServerMetadata = latestServerMetadata
        self.pendingByteCount = pendingByteCount
        self.pendingEncoding = pendingEncoding
        self.pendingContentType = pendingContentType
        self.pendingNotes = pendingNotes
    }

    public var resolvedServerVersion: Int? {
        latestServerMetadata?.version ?? serverCurrentVersion
    }
}

/// View model managing in-memory-only secret creation/editing, optimistic concurrency via `expectedVersion`,
/// offline write refusal, and explicit `409 Conflict` resolution without blind overwrites.
@Observable
public final class SecretEditorViewModel {
    private let dependencies: BovedaDependencies
    public let appContext: AppContext
    public let mode: SecretEditorMode
    public let project: String
    public let environment: String

    /// Draft fields live strictly in memory and are never persisted to disk or `UserDefaults`.
    public var name: String
    public var pathText: String
    public var valueText: String
    public var encoding: SecretEncoding
    public var contentType: String
    public var notes: String
    public var createFolders: Bool

    public private(set) var expectedVersion: Int?
    public private(set) var previousByteCount: Int?
    public private(set) var isSaving: Bool
    public private(set) var isLoadingConflictMetadata: Bool
    public private(set) var conflictState: WriteConflictState?
    public private(set) var savedMetadata: SecretMetadata?
    public var errorMessage: String?
    public var policyDeniedReason: String?

    public init(
        mode: SecretEditorMode,
        project: String,
        environment: String,
        dependencies: BovedaDependencies,
        appContext: AppContext,
        initialValueText: String = "",
        initialEncoding: SecretEncoding = .utf8
    ) {
        self.mode = mode
        self.project = project
        self.environment = environment
        self.dependencies = dependencies
        self.appContext = appContext
        self.valueText = initialValueText
        self.encoding = initialEncoding
        self.isSaving = false
        self.isLoadingConflictMetadata = false

        switch mode {
        case .create(let initialPath):
            self.name = ""
            self.pathText = initialPath.rawValue
            self.contentType = "text/plain"
            self.notes = ""
            self.createFolders = true
            self.expectedVersion = nil
            self.previousByteCount = nil
        case .edit(let existing):
            self.name = existing.name
            self.pathText = existing.path.rawValue
            self.contentType = existing.contentType ?? ""
            self.notes = existing.notes ?? ""
            self.createFolders = false
            self.expectedVersion = existing.version
            self.previousByteCount = existing.byteLength
        }
    }

    public var isEditing: Bool {
        if case .edit = mode {
            return true
        }
        return false
    }

    public var isOffline: Bool {
        appContext.isOffline
    }

    public var trimmedName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public var normalizedPath: SecretPath {
        SecretPath(pathText)
    }

    /// Computes exact byte count for the current draft, returning `nil` if base64 input is malformed.
    public var draftByteCount: Int? {
        switch encoding {
        case .utf8:
            return valueText.utf8.count
        case .base64:
            let compact = valueText.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let decoded = Data(base64Encoded: compact) else {
                return nil
            }
            return decoded.count
        }
    }

    public var canSave: Bool {
        !isOffline
            && !isSaving
            && !trimmedName.isEmpty
            && !valueText.isEmpty
            && draftByteCount != nil
    }

    /// Saves the secret, refusing offline writes and surfacing `409 Conflict` without ever retrying
    /// with `expectedVersion` dropped.
    @discardableResult
    public func save() async -> SecretMetadata? {
        clearErrors()

        guard let prepared = prepareSaveInput() else {
            return nil
        }

        isSaving = true
        defer { isSaving = false }

        do {
            let saved = try await dependencies.secrets.putSecret(
                project: project,
                environment: environment,
                name: trimmedName,
                input: prepared
            )
            savedMetadata = saved
            valueText = ""
            conflictState = nil
            return saved
        } catch let error as BovedaError {
            await handleSaveError(
                error,
                attemptedValue: prepared.value,
                contentType: prepared.contentType,
                notes: prepared.notes
            )
            return nil
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    private func prepareSaveInput() -> PutSecretInput? {
        guard !appContext.isOffline else {
            errorMessage = BovedaError.offlineReadOnly.localizedDescription
            return nil
        }
        guard !trimmedName.isEmpty else {
            errorMessage = "Secret name is required."
            return nil
        }

        do {
            let secretValue = try buildSecretValue()
            return PutSecretInput(
                path: normalizedPath,
                value: secretValue,
                contentType: normalizedOptional(contentType),
                notes: normalizedOptional(notes),
                expectedVersion: expectedVersion,
                createFolders: createFolders
            )
        } catch let error as BovedaError {
            errorMessage = error.localizedDescription
            return nil
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Updates `expectedVersion` to the server's latest version and dismisses the conflict sheet
    /// so the user can review their draft and explicitly save against the new version.
    public func reviewAndReloadServerVersion() {
        guard let conflict = conflictState else {
            return
        }
        if let latest = conflict.latestServerMetadata {
            expectedVersion = latest.version
            previousByteCount = latest.byteLength
            if let serverContentType = latest.contentType {
                contentType = serverContentType
            }
            if let serverNotes = latest.notes {
                notes = serverNotes
            }
        } else if let serverVersion = conflict.serverCurrentVersion {
            expectedVersion = serverVersion
        }
        conflictState = nil
        errorMessage = nil
    }

    /// Discards the in-memory pending edit and clears conflict state.
    public func discardPendingEdit() {
        valueText = ""
        conflictState = nil
        clearErrors()
    }

    private func buildSecretValue() throws -> SecretValue {
        switch encoding {
        case .utf8:
            return SecretValue(utf8: valueText)
        case .base64:
            let compact = valueText.trimmingCharacters(in: .whitespacesAndNewlines)
            return try SecretValue(wireValue: compact, encoding: .base64)
        }
    }

    private func handleSaveError(
        _ error: BovedaError,
        attemptedValue: SecretValue,
        contentType: String?,
        notes: String?
    ) async {
        switch error {
        case .conflict(let currentVersion):
            await captureWriteConflict(
                currentVersion: currentVersion,
                attemptedValue: attemptedValue,
                contentType: contentType,
                notes: notes
            )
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

    private func captureWriteConflict(
        currentVersion: Int?,
        attemptedValue: SecretValue,
        contentType: String?,
        notes: String?
    ) async {
        isLoadingConflictMetadata = true
        defer { isLoadingConflictMetadata = false }

        let latestMetadata = await fetchLatestServerMetadata()
        conflictState = WriteConflictState(
            expectedVersion: expectedVersion ?? 0,
            serverCurrentVersion: currentVersion ?? latestMetadata?.version,
            latestServerMetadata: latestMetadata,
            pendingByteCount: attemptedValue.byteCount,
            pendingEncoding: encoding,
            pendingContentType: contentType,
            pendingNotes: notes
        )
    }

    private func fetchLatestServerMetadata() async -> SecretMetadata? {
        do {
            let records = try await dependencies.secrets.listSecrets(
                project: project,
                environment: environment,
                path: normalizedPath,
                recursive: false,
                includeValues: false
            )
            return records.first(where: { $0.metadata.name == trimmedName })?.metadata
        } catch {
            return nil
        }
    }

    private func normalizedOptional(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func clearErrors() {
        errorMessage = nil
        policyDeniedReason = nil
    }
}

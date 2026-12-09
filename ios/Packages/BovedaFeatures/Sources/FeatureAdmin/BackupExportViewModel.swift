// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation
import SwiftUI

/// Strictly in-memory `Transferable` wrapper for encrypted vault backups.
///
/// Uses `DataRepresentation` so backup bytes stream directly to the system share sheet
/// without ever being written to app Documents, Caches, or temporary storage.
public struct EncryptedBackupDocument: Transferable, Sendable, Equatable {
    public let data: Data
    public let filename: String

    public init(data: Data, filename: String) {
        self.data = data
        self.filename = filename
    }

    public nonisolated static var transferRepresentation: some TransferRepresentation {
        DataRepresentation(exportedContentType: .data) { document in
            document.data
        }
        .suggestedFileName { document in
            document.filename
        }
    }
}

/// View model gating encrypted vault backup exports behind biometric authentication and memory-only transfer.
@Observable
public final class BackupExportViewModel {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext
    private let nowProvider: () -> Date

    public private(set) var exportedDocument: EncryptedBackupDocument?
    public private(set) var exportedAt: Date?
    public private(set) var isExporting = false
    public private(set) var policyDeniedReason: String?
    public private(set) var isOffline = false
    public private(set) var errorMessage: String?

    public init(
        dependencies: BovedaDependencies,
        appContext: AppContext,
        nowProvider: @escaping () -> Date = { Date() }
    ) {
        self.dependencies = dependencies
        self.appContext = appContext
        self.nowProvider = nowProvider
    }

    /// Authenticates via biometrics and fetches the encrypted backup payload strictly into memory.
    @discardableResult
    public func exportEncryptedBackup() async throws -> EncryptedBackupDocument {
        isExporting = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isExporting = false }

        do {
            try await dependencies.biometricGate.authenticate(
                reason: "Authenticate to export an encrypted vault backup"
            )
            let bytes = try await dependencies.backup.exportBackup()
            let timestamp = nowProvider()
            let filename = Self.makeFilename(for: timestamp)
            let document = EncryptedBackupDocument(data: bytes, filename: filename)
            exportedDocument = document
            exportedAt = timestamp
            isOffline = false
            return document
        } catch let error as BovedaError {
            handleError(error)
            throw error
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Discards the in-memory backup bytes immediately.
    public func clearExportedBackup() {
        exportedDocument = nil
        exportedAt = nil
    }

    /// Automatically purges in-memory backup data when the app leaves the active foreground state.
    public func handleScenePhaseChange(_ phase: ScenePhase) {
        if phase != .active {
            clearExportedBackup()
        }
    }

    public static func makeFilename(for date: Date) -> String {
        let stamp = date
            .formatted(.iso8601.year().month().day().time(includingFractionalSeconds: false))
            .replacingOccurrences(of: ":", with: "-")
        return "boveda-backup-\(stamp).enc"
    }

    private func handleError(_ error: BovedaError) {
        switch error {
        case .forbidden(let reason):
            policyDeniedReason = reason.isEmpty ? "Backup export denied by vault policy." : reason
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

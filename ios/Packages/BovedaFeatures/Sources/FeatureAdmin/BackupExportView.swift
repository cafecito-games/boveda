// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

/// Biometric-gated encrypted backup export screen streaming data directly to the system share sheet.
public struct BackupExportView: View {
    @Environment(\.scenePhase) private var scenePhase

    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    @State private var viewModel: BackupExportViewModel

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
        self._viewModel = State(
            initialValue: BackupExportViewModel(dependencies: dependencies, appContext: appContext)
        )
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                BovedaBanner(
                    tone: .warning,
                    title: "Encrypted export only — memory to share sheet",
                    detail: "Backups stay encrypted under the server's key envelope and transfer directly "
                        + "from memory to the system share sheet without touching app storage. "
                        + "Restoring a backup is CLI-only."
                )

                if viewModel.isOffline || appContext.isOffline {
                    OfflineReadOnlyBanner(showsWriteRefusalNote: false)
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(
                        reason: reason,
                        title: "Backup export denied",
                        actionSummary: "GET /v1/admin/backup"
                    )
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(tone: .danger, title: "Export failed", detail: errorMessage)
                }

                if let document = viewModel.exportedDocument {
                    readyToShareCard(document)
                } else {
                    prepareExportButton
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Export Backup")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .onDisappear {
            viewModel.clearExportedBackup()
        }
        .onChange(of: scenePhase) { _, newPhase in
            viewModel.handleScenePhaseChange(newPhase)
        }
    }

    private var prepareExportButton: some View {
        Button {
            Task {
                _ = try? await viewModel.exportEncryptedBackup()
            }
        } label: {
            HStack(spacing: BovedaSpacing.small) {
                if viewModel.isExporting {
                    ProgressView()
                        .tint(BovedaColors.accentForeground)
                } else {
                    Image(systemName: "faceid")
                }
                Text("Authenticate & Export Backup")
            }
            .font(BovedaTypography.bodyStrong)
            .foregroundStyle(BovedaColors.accentForeground)
            .frame(maxWidth: .infinity, minHeight: 50)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .fill(BovedaColors.accent)
            )
        }
        .buttonStyle(.plain)
        .disabled(viewModel.isExporting || viewModel.isOffline || appContext.isOffline)
    }

    private func readyToShareCard(_ document: EncryptedBackupDocument) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            backupSummaryCard(document)

            ShareLink(
                item: document,
                preview: SharePreview(document.filename)
            ) {
                HStack(spacing: BovedaSpacing.small) {
                    Image(systemName: "square.and.arrow.up")
                    Text("Share Encrypted Backup")
                }
                .font(BovedaTypography.bodyStrong)
                .foregroundStyle(BovedaColors.accentForeground)
                .frame(maxWidth: .infinity, minHeight: 50)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.accent)
                )
            }
            .buttonStyle(.plain)

            Button {
                viewModel.clearExportedBackup()
            } label: {
                Text("Discard from memory")
                    .font(BovedaTypography.subheadlineStrong)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .frame(maxWidth: .infinity, minHeight: 44)
            }
            .buttonStyle(.plain)
        }
    }

    private func backupSummaryCard(_ document: EncryptedBackupDocument) -> some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            VStack(spacing: 0) {
                BovedaKeyValueRow(
                    label: "File",
                    value: document.filename,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Size",
                    value: "\(document.data.count) bytes",
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Storage",
                    value: "In-memory only",
                    isMonospace: true,
                    valueColor: BovedaColors.success,
                    showsDivider: false
                )
            }
        }
    }
}

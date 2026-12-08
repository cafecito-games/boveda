// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import SwiftUI

/// Displays immutable version history for a secret and allows biometric-gated rollback to older versions.
public struct VersionHistoryView: View {
    @State private var viewModel: VersionHistoryViewModel
    @State private var versionPendingRollback: SecretVersion?
    private let onRolledBack: ((SecretMetadata) -> Void)?

    public init(
        metadata: SecretMetadata,
        dependencies: BovedaDependencies,
        appContext: AppContext,
        onRolledBack: ((SecretMetadata) -> Void)? = nil
    ) {
        self._viewModel = State(
            initialValue: VersionHistoryViewModel(
                metadata: metadata,
                dependencies: dependencies,
                appContext: appContext
            )
        )
        self.onRolledBack = onRolledBack
    }

    public init(
        viewModel: VersionHistoryViewModel,
        onRolledBack: ((SecretMetadata) -> Void)? = nil
    ) {
        self._viewModel = State(initialValue: viewModel)
        self.onRolledBack = onRolledBack
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                headerSection

                if viewModel.isOffline {
                    OfflineReadOnlyBanner(showsWriteRefusalNote: true)
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(reason: reason)
                } else if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(
                        tone: .danger,
                        title: "Unable to load history",
                        detail: errorMessage
                    )
                }

                if viewModel.isLoading && viewModel.versions.isEmpty {
                    BovedaLoadingView("Loading version history…")
                } else if viewModel.versions.isEmpty {
                    BovedaEmptyStateView(
                        systemImage: "clock.arrow.circlepath",
                        title: "No versions recorded",
                        message: "Version history will appear here once the secret is saved."
                    )
                } else {
                    versionsTimeline
                    rollbackExplanationBanner
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("History")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .task {
            await viewModel.loadVersions()
        }
        .refreshable {
            await viewModel.loadVersions()
        }
        .sheet(item: $versionPendingRollback) { version in
            DangerConfirmSheet(
                title: "Roll back to v\(version.version)?",
                targetLabel: "\(viewModel.secretName) · \(viewModel.path.rawValue)",
                consequences: [
                    "Writes a new version (v\(viewModel.currentVersion + 1)) "
                        + "with the exact bytes from v\(version.version).",
                    "Existing versions remain in history; nothing is erased.",
                    "Workloads reading this secret will receive the restored bytes immediately.",
                ],
                confirmButtonTitle: "Roll back with Face ID",
                onConfirm: {
                    let updated = try await viewModel.rollback(to: version.version)
                    onRolledBack?(updated)
                }
            )
        }
    }

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
            Text(viewModel.secretName)
                .font(BovedaTypography.monoTitle)
                .foregroundStyle(BovedaColors.textPrimary)

            let versionCount = viewModel.versions.count
            let label = versionCount == 1 ? "1 version" : "\(versionCount) versions"
            Text("\(label) · values are never fetched in history")
                .font(BovedaTypography.subheadline)
                .foregroundStyle(BovedaColors.textSecondary)
        }
    }

    private var versionsTimeline: some View {
        VStack(spacing: BovedaSpacing.small) {
            ForEach(viewModel.versions) { entry in
                versionRow(entry)
            }
        }
    }

    private func versionRow(_ entry: SecretVersion) -> some View {
        let isCurrent = entry.version == viewModel.currentVersion

        return HStack(alignment: .top, spacing: BovedaSpacing.medium) {
            timelineRail(isCurrent: isCurrent)

            BovedaCard(
                padding: BovedaSpacing.medium,
                backgroundColor: isCurrent ? BovedaColors.accent.opacity(0.08) : BovedaColors.surfaceSubtle,
                borderColor: isCurrent ? BovedaColors.accent.opacity(0.26) : BovedaColors.hairline
            ) {
                versionCardBody(entry, isCurrent: isCurrent)
            }
        }
    }

    private func timelineRail(isCurrent: Bool) -> some View {
        VStack(spacing: 0) {
            Circle()
                .fill(isCurrent ? BovedaColors.accent : Color.clear)
                .overlay(
                    Circle()
                        .strokeBorder(
                            isCurrent ? BovedaColors.accent : BovedaColors.textTertiary,
                            lineWidth: 2
                        )
                )
                .frame(width: 11, height: 11)
                .padding(.top, 16)

            Rectangle()
                .fill(BovedaColors.hairline)
                .frame(width: 1)
                .frame(maxHeight: .infinity)
        }
        .frame(width: 18)
    }

    private func versionCardBody(_ entry: SecretVersion, isCurrent: Bool) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            HStack(spacing: BovedaSpacing.small) {
                Text("v\(entry.version)")
                    .font(BovedaTypography.monoBody)
                    .foregroundStyle(isCurrent ? BovedaColors.accent : BovedaColors.textPrimary)

                if isCurrent {
                    BovedaBadge("CURRENT", tone: .accent, isMonospace: true)
                }

                Spacer()

                Text(entry.createdAt.formatted(date: .abbreviated, time: .shortened))
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            }

            Text("by \(entry.createdBy)")
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textSecondary)

            HStack(spacing: BovedaSpacing.xSmall) {
                BovedaBadge("\(entry.byteLength) bytes", tone: .neutral, isMonospace: true)
                BovedaBadge(
                    String(entry.sha256.prefix(12)) + "…",
                    tone: .neutral,
                    isMonospace: true
                )
            }

            if let notes = entry.notes, !notes.isEmpty {
                Text(notes)
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .italic()
            }

            if !isCurrent {
                rollbackButton(for: entry)
            }
        }
    }

    private func rollbackButton(for entry: SecretVersion) -> some View {
        Button {
            versionPendingRollback = entry
        } label: {
            HStack(spacing: BovedaSpacing.xSmall) {
                Image(systemName: "arrow.uturn.backward")
                Text("Roll back to v\(entry.version)")
            }
            .font(BovedaTypography.subheadlineStrong)
            .foregroundStyle(
                viewModel.isOffline ? BovedaColors.textTertiary : BovedaColors.textPrimary
            )
            .frame(maxWidth: .infinity, minHeight: 38)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                    .fill(BovedaColors.surfaceElevated)
            )
        }
        .buttonStyle(.plain)
        .disabled(viewModel.isOffline)
        .accessibilityIdentifier("version-rollback-button-\(entry.version)")
    }

    private var rollbackExplanationBanner: some View {
        BovedaBanner(
            tone: .info,
            title: "Append-only version history",
            detail: "Rolling back writes a new version with the old bytes. Nothing is erased."
        )
    }
}

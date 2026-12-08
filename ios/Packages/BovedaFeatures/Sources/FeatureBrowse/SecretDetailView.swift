// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import SwiftUI

/// Secret detail screen displaying masked-by-default value card, biometric reveal with auto-hide,
/// `scenePhase` clearing, binary/base64 indicator, expiring clipboard copy, metadata, and actions.
public struct SecretDetailView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var viewModel: SecretDetailViewModel
    @State private var isShowingEditor = false
    @State private var isShowingDeleteSheet = false
    @State private var isShowingHistory = false

    private let initialMetadata: SecretMetadata
    private let dependencies: BovedaDependencies
    private let appContext: AppContext
    private let onSecretChanged: (() -> Void)?
    private let onSecretDeleted: (() -> Void)?

    public init(
        metadata: SecretMetadata,
        dependencies: BovedaDependencies,
        appContext: AppContext,
        onSecretChanged: (() -> Void)? = nil,
        onSecretDeleted: (() -> Void)? = nil
    ) {
        self.initialMetadata = metadata
        self._viewModel = State(
            initialValue: SecretDetailViewModel(
                metadata: metadata,
                dependencies: dependencies,
                appContext: appContext
            )
        )
        self.dependencies = dependencies
        self.appContext = appContext
        self.onSecretChanged = onSecretChanged
        self.onSecretDeleted = onSecretDeleted
    }

    public init(
        viewModel: SecretDetailViewModel,
        dependencies: BovedaDependencies,
        appContext: AppContext,
        onSecretChanged: (() -> Void)? = nil,
        onSecretDeleted: (() -> Void)? = nil
    ) {
        self.initialMetadata = viewModel.metadata
        self._viewModel = State(initialValue: viewModel)
        self.dependencies = dependencies
        self.appContext = appContext
        self.onSecretChanged = onSecretChanged
        self.onSecretDeleted = onSecretDeleted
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
                        title: "Action failed",
                        detail: errorMessage
                    )
                }

                SecretValueSectionView(viewModel: viewModel)

                if viewModel.isRevealed {
                    SecretSecurityGuaranteesCard()
                }

                SecretMetadataCardView(metadata: viewModel.metadata)
                actionsRow
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle(viewModel.metadata.path.lastComponent)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            if viewModel.isRevealed {
                ToolbarItem(placement: .automatic) {
                    BovedaBadge(
                        "hides in \(viewModel.formattedCountdown)",
                        tone: .warning,
                        isMonospace: true,
                        systemImage: "clock"
                    )
                    .accessibilityIdentifier("secret-countdown-badge")
                }
            }
        }
        .onChange(of: initialMetadata.id) { _, _ in
            viewModel.replaceSecret(initialMetadata)
        }
        .onChange(of: scenePhase) { _, newPhase in
            viewModel.handleScenePhaseChange(newPhase)
        }
        .onDisappear {
            viewModel.clearRevealedValue()
        }
        .sheet(isPresented: $isShowingEditor) {
            SecretEditorView(
                mode: .edit(existing: viewModel.metadata),
                project: viewModel.metadata.project,
                environment: viewModel.metadata.environment,
                dependencies: dependencies,
                appContext: appContext,
                initialValueText: viewModel.revealedUTF8Text ?? "",
                initialEncoding: viewModel.revealedEncoding ?? .utf8,
                onSaved: { updated in
                    viewModel.updateMetadata(updated)
                    onSecretChanged?()
                }
            )
        }
        .sheet(isPresented: $isShowingDeleteSheet) {
            DangerConfirmSheet(
                title: "Delete secret?",
                targetLabel: "\(viewModel.metadata.path.rawValue)/\(viewModel.metadata.name)",
                consequences: [
                    "Permanently removes \(viewModel.metadata.name) and all \(viewModel.metadata.version) version(s).",
                    "Workloads reading this secret will receive 404 Not Found.",
                ],
                confirmButtonTitle: "Delete with Face ID",
                onConfirm: {
                    try await viewModel.deleteSecret()
                    onSecretDeleted?()
                    dismiss()
                }
            )
        }
        .navigationDestination(isPresented: $isShowingHistory) {
            VersionHistoryView(
                metadata: viewModel.metadata,
                dependencies: dependencies,
                appContext: appContext,
                onRolledBack: { updated in
                    viewModel.updateMetadata(updated)
                    onSecretChanged?()
                }
            )
        }
    }

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            Text(viewModel.metadata.name)
                .font(BovedaTypography.monoTitle)
                .foregroundStyle(BovedaColors.textPrimary)
                .textSelection(.enabled)

            HStack(spacing: BovedaSpacing.xSmall) {
                BovedaBadge("v\(viewModel.metadata.version)", tone: .accent, isMonospace: true)
                BovedaBadge("\(viewModel.displayedByteCount) bytes", tone: .neutral, isMonospace: true)
                BovedaBadge(viewModel.metadata.environment, tone: .neutral, isMonospace: true)
                if let contentType = viewModel.metadata.contentType, !contentType.isEmpty {
                    BovedaBadge(contentType, tone: .neutral, isMonospace: true)
                }
            }
        }
    }

    private var actionsRow: some View {
        HStack(spacing: BovedaSpacing.small) {
            Button {
                isShowingEditor = true
            } label: {
                HStack(spacing: BovedaSpacing.xSmall) {
                    Image(systemName: "pencil")
                    Text("Edit")
                }
                .font(BovedaTypography.subheadlineStrong)
                .foregroundStyle(viewModel.isOffline ? BovedaColors.textTertiary : BovedaColors.textPrimary)
                .frame(maxWidth: .infinity, minHeight: 46)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.surfaceElevated)
                )
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isOffline)
            .accessibilityIdentifier("secret-edit-button")

            Button {
                isShowingHistory = true
            } label: {
                HStack(spacing: BovedaSpacing.xSmall) {
                    Image(systemName: "clock.arrow.circlepath")
                    Text("History")
                }
                .font(BovedaTypography.subheadlineStrong)
                .foregroundStyle(BovedaColors.textPrimary)
                .frame(maxWidth: .infinity, minHeight: 46)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.surfaceElevated)
                )
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("secret-history-button")

            Button {
                isShowingDeleteSheet = true
            } label: {
                Image(systemName: "trash")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(viewModel.isOffline ? BovedaColors.textTertiary : BovedaColors.danger)
                    .frame(width: 48, height: 46)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(
                                viewModel.isOffline
                                    ? BovedaColors.surfaceSubtle
                                    : BovedaColors.danger.opacity(0.14)
                            )
                    )
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isOffline)
            .accessibilityLabel("Delete secret")
            .accessibilityIdentifier("secret-delete-button")
        }
    }
}

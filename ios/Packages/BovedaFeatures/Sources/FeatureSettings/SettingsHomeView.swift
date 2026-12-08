// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

/// Settings tab root screen managing server profiles, server status, device identity, diagnostics, and revocation.
public struct SettingsHomeView: View {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext
    private let onAddServer: () -> Void

    @State private var viewModel: SettingsViewModel
    @State private var isPresentingRevokeDevice = false
    @State private var profilePendingRemoval: ServerProfile?

    public init(
        dependencies: BovedaDependencies,
        appContext: AppContext,
        onAddServer: @escaping () -> Void = {}
    ) {
        self.dependencies = dependencies
        self.appContext = appContext
        self.onAddServer = onAddServer
        self._viewModel = State(
            initialValue: SettingsViewModel(dependencies: dependencies, appContext: appContext)
        )
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                if viewModel.isOffline || appContext.isOffline {
                    OfflineReadOnlyBanner(
                        showsWriteRefusalNote: false,
                        onRetry: { Task { await viewModel.loadAll() } }
                    )
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(reason: reason, title: "Settings query restricted")
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(tone: .danger, title: "Error", detail: errorMessage)
                }

                if let statusMessage = viewModel.statusBannerMessage {
                    BovedaBanner(tone: .info, title: statusMessage)
                }

                serverSection
                serverProfilesSection
                thisDeviceSection
                dataSection
                accessSection
                diagnosticsFootnote
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Settings")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .refreshable {
            await viewModel.loadAll()
        }
        .task {
            await viewModel.loadAll()
        }
        .sheet(isPresented: $isPresentingRevokeDevice) {
            DangerConfirmSheet(
                title: "Revoke this device",
                targetLabel: viewModel.whoami?.identityID ?? viewModel.activeProfile?.identityID,
                consequences: [
                    "The current bearer token is revoked on the Boveda server immediately.",
                    "All locally cached metadata is purged and this server profile is removed.",
                    "You will need to scan a fresh enrollment QR code to sign back in.",
                ],
                confirmButtonTitle: "Revoke with Face ID",
                onConfirm: { try await viewModel.revokeThisDevice() }
            )
        }
        .sheet(item: $profilePendingRemoval) { profile in
            DangerConfirmSheet(
                title: "Remove server",
                targetLabel: profile.baseURL.host ?? profile.name,
                consequences: [
                    "Removes \(profile.name) from this device.",
                    "Purges all locally cached metadata for this server profile.",
                ],
                confirmButtonTitle: "Remove with Face ID",
                onConfirm: { try await viewModel.removeProfile(profile) }
            )
        }
    }
}

private extension SettingsHomeView {
    var serverSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Server")

            NavigationLink {
                ServerStatusDetailView(viewModel: viewModel)
            } label: {
                BovedaCard(padding: BovedaSpacing.medium) {
                    VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                        HStack(spacing: BovedaSpacing.small) {
                            Circle()
                                .fill(viewModel.isServerHealthy ? BovedaColors.success : BovedaColors.warning)
                                .frame(width: 8, height: 8)

                            Text(
                                viewModel.activeProfile?.baseURL.host
                                    ?? viewModel.activeProfile?.name
                                    ?? "Not enrolled"
                            )
                            .font(BovedaTypography.monoSubheadline)
                            .foregroundStyle(BovedaColors.textPrimary)
                            .lineLimit(1)

                            Spacer()

                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(BovedaColors.textTertiary)
                        }

                        serverChipsRow
                    }
                }
            }
            .buttonStyle(.plain)
        }
    }

    var serverChipsRow: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: BovedaSpacing.xSmall) {
                if let version = viewModel.adminStatus?.version ?? viewModel.healthz?.version {
                    BovedaBadge("v\(version)", tone: .neutral, isMonospace: true)
                }
                BovedaBadge(
                    viewModel.isServerHealthy ? "healthy" : (viewModel.healthz?.status ?? "unknown"),
                    tone: viewModel.isServerHealthy ? .success : .warning,
                    isMonospace: true
                )
                if let readyStatus = viewModel.readyz?.status {
                    BovedaBadge(
                        readyStatus,
                        tone: viewModel.isServerReady ? .accent : .warning,
                        isMonospace: true
                    )
                }
                if let driver = viewModel.adminStatus?.storageDriver {
                    BovedaBadge(driver, tone: .neutral, isMonospace: true)
                }
            }
        }
    }

    var serverProfilesSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Server profiles") {
                Button("Add server") {
                    onAddServer()
                }
                .font(BovedaTypography.caption.weight(.semibold))
                .foregroundStyle(BovedaColors.accent)
            }

            if viewModel.profiles.isEmpty {
                BovedaCard(padding: BovedaSpacing.medium) {
                    Text("No enrolled server profiles.")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            } else {
                BovedaCard(padding: 0) {
                    VStack(spacing: 0) {
                        ForEach(Array(viewModel.profiles.enumerated()), id: \.element.id) { index, profile in
                            profileRow(profile, showsDivider: index < viewModel.profiles.count - 1)
                        }
                    }
                }
            }
        }
    }

    func profileRow(_ profile: ServerProfile, showsDivider: Bool) -> some View {
        let isActive = profile.id == viewModel.activeProfile?.id
        return VStack(spacing: 0) {
            HStack(spacing: BovedaSpacing.small) {
                Button {
                    if !isActive {
                        Task { await viewModel.switchProfile(to: profile.id) }
                    }
                } label: {
                    HStack(spacing: BovedaSpacing.small) {
                        Image(systemName: isActive ? "checkmark.circle.fill" : "circle")
                            .foregroundStyle(isActive ? BovedaColors.accent : BovedaColors.textTertiary)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(profile.name)
                                .font(BovedaTypography.subheadlineStrong)
                                .foregroundStyle(BovedaColors.textPrimary)
                            Text(profile.baseURL.absoluteString)
                                .font(BovedaTypography.monoCaption)
                                .foregroundStyle(BovedaColors.textTertiary)
                                .lineLimit(1)
                        }
                        Spacer()
                    }
                }
                .buttonStyle(.plain)

                Button {
                    profilePendingRemoval = profile
                } label: {
                    Image(systemName: "trash")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(BovedaColors.danger)
                        .padding(6)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Remove \(profile.name)")
            }
            .padding(.horizontal, BovedaSpacing.medium)
            .padding(.vertical, BovedaSpacing.medium)

            if showsDivider {
                Rectangle()
                    .fill(BovedaColors.hairline)
                    .frame(height: 1)
                    .padding(.leading, BovedaSpacing.medium)
            }
        }
    }

    var thisDeviceSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("This device")
            BovedaCard(padding: 0) {
                VStack(spacing: 0) {
                    NavigationLink {
                        IdentityPoliciesView(viewModel: viewModel)
                    } label: {
                        SettingsRowLabel(
                            title: "Identity and policies",
                            detail: viewModel.whoami?.authType.rawValue ?? "—",
                            showsDivider: true
                        )
                    }
                    .buttonStyle(.plain)

                    NavigationLink {
                        IdentityPoliciesView(viewModel: viewModel)
                    } label: {
                        SettingsRowLabel(
                            title: "Token",
                            detail: viewModel.tokenExpirySummary(),
                            showsDivider: false
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    var dataSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Data")
            BovedaCard(padding: 0) {
                VStack(spacing: 0) {
                    Button {
                        Task { _ = try? await viewModel.clearMetadataCache() }
                    } label: {
                        SettingsRowLabel(
                            title: "Clear metadata cache",
                            detail: "",
                            showsChevron: false,
                            showsDivider: true
                        )
                    }
                    .buttonStyle(.plain)

                    NavigationLink {
                        DiagnosticsView(viewModel: viewModel)
                    } label: {
                        SettingsRowLabel(
                            title: "Diagnostics",
                            detail: "\(viewModel.diagnostics.count)",
                            showsDivider: false
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    var accessSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Access")
            BovedaCard(padding: 0) {
                VStack(spacing: 0) {
                    Button {
                        isPresentingRevokeDevice = true
                    } label: {
                        SettingsRowLabel(
                            title: "Revoke this device",
                            detail: "Face ID",
                            titleColor: BovedaColors.danger,
                            showsDivider: viewModel.activeProfile != nil
                        )
                    }
                    .buttonStyle(.plain)

                    if let active = viewModel.activeProfile {
                        Button {
                            profilePendingRemoval = active
                        } label: {
                            SettingsRowLabel(
                                title: "Remove server and wipe",
                                detail: "Face ID",
                                titleColor: BovedaColors.danger,
                                showsDivider: false
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    var diagnosticsFootnote: some View {
        HStack(alignment: .top, spacing: BovedaSpacing.small) {
            Image(systemName: "info.circle")
                .font(.caption)
                .foregroundStyle(BovedaColors.textTertiary)
                .padding(.top, 2)

            Text("Diagnostics contain request IDs and timings only. No tokens, no secret values.")
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textTertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(BovedaSpacing.medium)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(BovedaColors.surfaceSubtle)
        )
    }
}

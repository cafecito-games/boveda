// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import Observation
import SwiftUI

/// Navigation destinations reachable from `AdminHomeView`.
///
/// Rekey and restore are intentionally omitted so no code path can reach them from mobile.
public enum AdminDestination: Hashable, Sendable, CaseIterable {
    case projects
    case identities
    case policyCheck
    case oidcSimulator
    case backupExport
}

/// View model backing `AdminHomeView` for loading summary vault counts.
@Observable
public final class AdminHomeViewModel {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    public private(set) var adminStatus: AdminStatus?
    public private(set) var isLoading = false
    public private(set) var policyDeniedReason: String?
    public private(set) var isOffline = false
    public private(set) var errorMessage: String?

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
    }

    public var summarySubtitle: String {
        guard let adminStatus else {
            return "\(appContext.projects.count) projects"
        }
        return "v\(adminStatus.version) · \(adminStatus.projectCount) projects · "
            + "\(adminStatus.identityCount) identities"
    }

    public func loadStatus() async {
        isLoading = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isLoading = false }

        do {
            adminStatus = try await dependencies.status.adminStatus()
            isOffline = false
        } catch let error as BovedaError {
            switch error {
            case .forbidden(let reason):
                policyDeniedReason = reason.isEmpty ? "Admin access denied by vault policy." : reason
            case .networkUnavailable, .offlineReadOnly:
                isOffline = true
                appContext.isOffline = true
            case .credentialInvalidated(let reason):
                errorMessage = error.localizedDescription
                Task { await dependencies.onCredentialInvalidated(reason) }
            default:
                errorMessage = error.localizedDescription
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

/// Admin tab root screen with navigation to vault management tools and explicit mobile exclusions.
public struct AdminHomeView: View {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    @State private var viewModel: AdminHomeViewModel

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
        self._viewModel = State(
            initialValue: AdminHomeViewModel(dependencies: dependencies, appContext: appContext)
        )
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                statusHeader

                if viewModel.isOffline || appContext.isOffline {
                    OfflineReadOnlyBanner(
                        onRetry: {
                            Task { await viewModel.loadStatus() }
                        }
                    )
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(
                        reason: reason,
                        title: "Admin API restricted",
                        actionSummary: "GET /v1/admin/status"
                    )
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(
                        tone: .danger,
                        title: "Unable to load admin status",
                        detail: errorMessage
                    )
                }

                vaultSection
                accessSection
                maintenanceSection
                excludedOperationsSection
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Admin")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .refreshable {
            await viewModel.loadStatus()
        }
        .task {
            await viewModel.loadStatus()
        }
    }

    private var statusHeader: some View {
        HStack(spacing: BovedaSpacing.small) {
            BovedaBadge(
                "admin api",
                tone: viewModel.policyDeniedReason == nil && !viewModel.isOffline ? .success : .warning,
                isMonospace: true,
                showStatusDot: true
            )

            Text(viewModel.summarySubtitle)
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textTertiary)
                .lineLimit(1)
        }
    }

    private var vaultSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Vault")
            BovedaCard(padding: 0) {
                NavigationLink {
                    ProjectsListView(dependencies: dependencies, appContext: appContext)
                } label: {
                    AdminNavigationRow(
                        glyph: "P",
                        tint: BovedaColors.accent,
                        title: "Projects & Environments",
                        detail: viewModel.adminStatus.map { "\($0.projectCount)" }
                            ?? "\(appContext.projects.count)",
                        showsDivider: false
                    )
                }
                .buttonStyle(.plain)
            }
        }
    }

    private var accessSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Access")
            BovedaCard(padding: 0) {
                VStack(spacing: 0) {
                    NavigationLink {
                        IdentitiesListView(dependencies: dependencies, appContext: appContext)
                    } label: {
                        AdminNavigationRow(
                            glyph: "I",
                            tint: Color(bovedaHex: 0xA78BFA),
                            title: "Identities",
                            detail: viewModel.adminStatus.map { "\($0.identityCount)" } ?? "",
                            showsDivider: true
                        )
                    }
                    .buttonStyle(.plain)

                    NavigationLink {
                        PolicyCheckView(dependencies: dependencies, appContext: appContext)
                    } label: {
                        AdminNavigationRow(
                            glyph: "C",
                            tint: Color(bovedaHex: 0xA78BFA),
                            title: "Policy Check",
                            detail: "Dry run",
                            showsDivider: true
                        )
                    }
                    .buttonStyle(.plain)

                    NavigationLink {
                        OIDCSimulatorView(dependencies: dependencies, appContext: appContext)
                    } label: {
                        AdminNavigationRow(
                            glyph: "O",
                            tint: Color(bovedaHex: 0xA78BFA),
                            title: "OIDC Claim Simulator",
                            detail: "",
                            showsDivider: false
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var maintenanceSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Maintenance")
            BovedaCard(padding: 0) {
                NavigationLink {
                    BackupExportView(dependencies: dependencies, appContext: appContext)
                } label: {
                    AdminNavigationRow(
                        glyph: "B",
                        tint: BovedaColors.warning,
                        title: "Encrypted Backup Export",
                        detail: "Face ID",
                        showsDivider: false
                    )
                }
                .buttonStyle(.plain)
            }
        }
    }

    /// Read-only informational callout explaining why `rekey` and `restore` are CLI-only.
    private var excludedOperationsSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Not available on iOS")

            VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("boveda admin rekey")
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(BovedaColors.textSecondary)
                    Text("Re-wraps every DEK. Irreversible, and a mistap on a phone has no undo.")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text("boveda admin restore")
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(BovedaColors.textSecondary)
                    Text("Overwrites the live vault from a backup file. CLI only, deliberately.")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(BovedaSpacing.medium)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                    .fill(BovedaColors.surfaceSubtle)
            )
            .overlay(
                RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                    .strokeBorder(
                        BovedaColors.hairlineStrong,
                        style: StrokeStyle(lineWidth: 1, dash: [5, 4])
                    )
            )
        }
    }
}

private struct AdminNavigationRow: View {
    let glyph: String
    let tint: Color
    let title: String
    let detail: String
    let showsDivider: Bool

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: BovedaSpacing.medium) {
                Text(glyph)
                    .font(BovedaTypography.monoBadge)
                    .foregroundStyle(tint)
                    .frame(width: 28, height: 28)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                            .fill(tint.opacity(0.15))
                    )

                Text(title)
                    .font(BovedaTypography.bodyStrong)
                    .foregroundStyle(BovedaColors.textPrimary)

                Spacer(minLength: BovedaSpacing.small)

                if !detail.isEmpty {
                    Text(detail)
                        .font(BovedaTypography.subheadline)
                        .foregroundStyle(BovedaColors.textTertiary)
                }

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(BovedaColors.textTertiary)
            }
            .padding(.horizontal, BovedaSpacing.medium)
            .frame(minHeight: 52)

            if showsDivider {
                Rectangle()
                    .fill(BovedaColors.hairline)
                    .frame(height: 1)
                    .padding(.leading, 52)
            }
        }
    }
}

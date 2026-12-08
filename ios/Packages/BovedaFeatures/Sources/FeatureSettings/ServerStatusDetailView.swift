// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import Foundation
import SwiftUI

/// Detail screen presenting `/v1/healthz`, `/v1/readyz`, and `/v1/admin/status`.
public struct ServerStatusDetailView: View {
    private let viewModel: SettingsViewModel

    public init(viewModel: SettingsViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                healthSection

                if let reason = viewModel.adminStatusDeniedReason {
                    PolicyDeniedBanner(
                        reason: reason,
                        title: "Admin status restricted",
                        actionSummary: "GET /v1/admin/status"
                    )
                }

                if let status = viewModel.adminStatus {
                    adminStatusSection(status)
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Server Status")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .refreshable {
            await viewModel.loadServerStatus()
        }
    }

    private var healthSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Health endpoints")
            BovedaCard(padding: BovedaSpacing.medium) {
                VStack(spacing: 0) {
                    BovedaKeyValueRow(
                        label: "/v1/healthz",
                        value: viewModel.healthz.map { "\($0.status) (\($0.listener))" } ?? "Unavailable",
                        isMonospace: true,
                        valueColor: viewModel.isServerHealthy ? BovedaColors.success : BovedaColors.warning,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "/v1/readyz",
                        value: viewModel.readyz.map { "\($0.status) (\($0.listener))" } ?? "Unavailable",
                        isMonospace: true,
                        valueColor: viewModel.isServerReady ? BovedaColors.success : BovedaColors.warning,
                        showsDivider: false
                    )
                }
            }
        }
    }

    private func adminStatusSection(_ status: AdminStatus) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Admin status")
            BovedaCard(padding: BovedaSpacing.medium) {
                VStack(spacing: 0) {
                    BovedaKeyValueRow(label: "Version", value: status.version, isMonospace: true, showsDivider: true)
                    BovedaKeyValueRow(
                        label: "Storage",
                        value: storageSummary(status),
                        isMonospace: true,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "Active KEK",
                        value: status.activeKEKID,
                        isMonospace: true,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "Projects",
                        value: "\(status.projectCount) (\(status.environmentCount) envs)",
                        isMonospace: true,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "Secrets",
                        value: "\(status.secretCount)",
                        isMonospace: true,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "Identities",
                        value: "\(status.identityCount)",
                        isMonospace: true,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "Audit buffer",
                        value: "\(status.auditBuffered) events",
                        isMonospace: true,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "Uptime",
                        value: SettingsViewModel.formatDuration(seconds: Int(status.uptimeSeconds)),
                        isMonospace: true,
                        showsDivider: false
                    )
                }
            }
        }
    }

    private func storageSummary(_ status: AdminStatus) -> String {
        var components = [status.storageDriver]
        if let bucket = status.storageBucket, !bucket.isEmpty {
            components.append(bucket)
        }
        if let prefix = status.storagePrefix, !prefix.isEmpty {
            components.append(prefix)
        }
        return components.joined(separator: " / ")
    }
}

struct SettingsRowLabel: View {
    let title: String
    let detail: String
    var titleColor: Color = BovedaColors.textPrimary
    var showsChevron: Bool = true
    let showsDivider: Bool

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: BovedaSpacing.small) {
                Text(title)
                    .font(BovedaTypography.bodyStrong)
                    .foregroundStyle(titleColor)

                Spacer(minLength: BovedaSpacing.small)

                if !detail.isEmpty {
                    Text(detail)
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                        .lineLimit(1)
                }

                if showsChevron {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            }
            .padding(.horizontal, BovedaSpacing.medium)
            .frame(minHeight: 50)

            if showsDivider {
                Rectangle()
                    .fill(BovedaColors.hairline)
                    .frame(height: 1)
                    .padding(.leading, BovedaSpacing.medium)
            }
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import Foundation
import SwiftUI

/// Displays live `/v1/auth/whoami` identity attributes, token expiry countdown, and effective policies.
public struct IdentityPoliciesView: View {
    private let viewModel: SettingsViewModel
    @State private var isPresentingRevokeDevice = false

    public init(viewModel: SettingsViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                HStack(spacing: BovedaSpacing.xxSmall) {
                    Text("Live from")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                    Text("/v1/auth/whoami")
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textSecondary)
                }

                if let whoami = viewModel.whoami {
                    identityCard(whoami)
                    tokenCard
                    effectivePoliciesSection(whoami.policies)
                    revokeButton
                } else if viewModel.isLoading {
                    BovedaLoadingView("Loading device identity…")
                } else {
                    BovedaEmptyStateView(
                        systemImage: "person.crop.circle.badge.questionmark",
                        title: "Identity unavailable",
                        message: "Connect to the Boveda server to inspect your effective policies.",
                        actionTitle: "Retry",
                        action: {
                            Task { await viewModel.loadIdentityAndPolicies() }
                        }
                    )
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("This Device")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .refreshable {
            await viewModel.loadIdentityAndPolicies()
        }
        .task {
            if viewModel.whoami == nil {
                await viewModel.loadIdentityAndPolicies()
            }
        }
        .sheet(isPresented: $isPresentingRevokeDevice) {
            DangerConfirmSheet(
                title: "Revoke this device",
                targetLabel: viewModel.whoami?.identityID,
                consequences: [
                    "The live bearer token is revoked on the server immediately.",
                    "Cached metadata and this profile are removed from the device.",
                ],
                confirmButtonTitle: "Revoke with Face ID",
                onConfirm: {
                    try await viewModel.revokeThisDevice()
                }
            )
        }
    }

    private func identityCard(_ whoami: WhoAmI) -> some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            VStack(spacing: 0) {
                BovedaKeyValueRow(
                    label: "Identity ID",
                    value: whoami.identityID,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Name",
                    value: whoami.identityName,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Auth type",
                    value: whoami.authType.rawValue,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Admin",
                    value: whoami.isAdmin ? "true" : "false",
                    isMonospace: true,
                    valueColor: whoami.isAdmin ? BovedaColors.warning : BovedaColors.textPrimary,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Network scope",
                    value: whoami.networkScope,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Listener",
                    value: whoami.listener,
                    isMonospace: true,
                    showsDivider: false
                )
            }
        }
    }

    private var tokenCard: some View {
        TimelineView(.periodic(from: .now, by: 30)) { context in
            let now = context.date
            VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                HStack {
                    Text("ACCESS TOKEN")
                        .font(BovedaTypography.sectionHeader)
                        .tracking(0.8)
                        .foregroundStyle(BovedaColors.accent)

                    Spacer()

                    Text(viewModel.tokenExpirySummary(referenceDate: now))
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textPrimary)
                }

                if let maxSummary = viewModel.maxExpirySummary(referenceDate: now) {
                    Text(maxSummary)
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.accentSoft)
                }

                if let expiresAt = viewModel.tokenExpiresAt {
                    Text("Expires at \(expiresAt.formatted(.iso8601))")
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textSecondary)
                }

                Text(
                    "Tokens stay in memory only and renew automatically until max_expires_at, "
                        + "then re-issue from the biometric Keychain credential."
                )
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(BovedaSpacing.medium)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                    .fill(BovedaColors.accent.opacity(0.08))
            )
            .overlay(
                RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                    .strokeBorder(BovedaColors.accent.opacity(0.24), lineWidth: 1)
            )
        }
    }

    private func effectivePoliciesSection(_ policies: [PolicyRule]) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Effective policies")

            if policies.isEmpty {
                BovedaCard(padding: BovedaSpacing.medium) {
                    Text("No explicit policy rules returned.")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            } else {
                VStack(spacing: BovedaSpacing.small) {
                    ForEach(Array(policies.enumerated()), id: \.offset) { _, rule in
                        EffectivePolicyRuleRow(rule: rule)
                    }
                }
            }
        }
    }

    private var revokeButton: some View {
        Button {
            isPresentingRevokeDevice = true
        } label: {
            Text("Revoke this device")
                .font(BovedaTypography.bodyStrong)
                .foregroundStyle(BovedaColors.danger)
                .frame(maxWidth: .infinity, minHeight: 48)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.danger.opacity(0.12))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .strokeBorder(BovedaColors.danger.opacity(0.26), lineWidth: 1)
                )
        }
        .buttonStyle(.plain)
    }
}

private struct EffectivePolicyRuleRow: View {
    let rule: PolicyRule

    private var accentColor: Color {
        rule.effect == .allow ? BovedaColors.success : BovedaColors.danger
    }

    private var scopeText: String {
        let projects = rule.projects.isEmpty ? "*" : rule.projects.joined(separator: ", ")
        let environments = rule.environments.isEmpty ? "*" : rule.environments.joined(separator: ", ")
        let paths = rule.paths.isEmpty ? "/**" : rule.paths.joined(separator: ", ")
        return "\(projects) / \(environments) / \(paths)"
    }

    var body: some View {
        HStack(spacing: 0) {
            Rectangle()
                .fill(accentColor)
                .frame(width: 3)

            VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                HStack(spacing: BovedaSpacing.small) {
                    BovedaBadge(
                        rule.effect.rawValue.uppercased(),
                        tone: rule.effect == .allow ? .success : .danger,
                        isMonospace: true
                    )

                    Text(rule.actions.joined(separator: ", "))
                        .font(BovedaTypography.caption.weight(.medium))
                        .foregroundStyle(BovedaColors.textPrimary)
                }

                Text(scopeText)
                    .font(BovedaTypography.monoCaption)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .textSelection(.enabled)
            }
            .padding(BovedaSpacing.medium)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(BovedaColors.surface)
        )
        .clipShape(RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .strokeBorder(BovedaColors.hairline, lineWidth: 1)
        )
    }
}

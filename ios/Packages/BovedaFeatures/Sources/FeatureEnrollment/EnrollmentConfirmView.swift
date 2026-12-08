// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import SwiftUI

struct EnrollmentConfirmView: View {
    let viewModel: EnrollmentViewModel
    let verification: EnrollmentVerification
    let onEnrolled: (ServerProfile) -> Void

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                    headerSection
                    summaryCard
                    effectivePoliciesSection
                    storageNotice
                    EnrollmentFeedbackBanners(viewModel: viewModel)
                }
                .padding(.horizontal, BovedaSpacing.screenHorizontal)
                .padding(.top, BovedaSpacing.large)
                .padding(.bottom, BovedaSpacing.xLarge)
            }

            confirmActions
                .padding(.horizontal, BovedaSpacing.screenHorizontal)
                .padding(.vertical, BovedaSpacing.large)
        }
    }

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            HStack(spacing: BovedaSpacing.small) {
                BovedaBadge(
                    "Reachable (\(verification.health.status))",
                    tone: .success,
                    systemImage: "checkmark"
                )
                Text("verified with /v1/healthz")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            }

            Text("Enroll this device")
                .font(BovedaTypography.largeTitle)
                .foregroundStyle(BovedaColors.textPrimary)
        }
    }

    private var summaryCard: some View {
        let roleLabel = verification.whoami.isAdmin ? "admin" : "standard"
        return BovedaCard(padding: BovedaSpacing.medium) {
            VStack(spacing: 0) {
                BovedaKeyValueRow(
                    label: "Server",
                    value: viewModel.pendingServerURLString ?? "Unknown",
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Identity",
                    value: verification.whoami.identityName,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Identity ID",
                    value: verification.whoami.identityID,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Auth type",
                    value: verification.whoami.authType.rawValue,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Health",
                    value: healthSummary(verification.health),
                    isMonospace: true,
                    valueColor: BovedaColors.success,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Scope",
                    value: "\(verification.whoami.networkScope) · \(roleLabel)",
                    isMonospace: true,
                    showsDivider: false
                )
            }
        }
    }

    private func healthSummary(_ health: ServerHealth) -> String {
        if let version = health.version, !version.isEmpty {
            return "\(health.status) · \(health.listener) · \(version)"
        }
        return "\(health.status) · \(health.listener)"
    }

    private var effectivePoliciesSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Effective policies · /v1/auth/whoami")

            if verification.whoami.policies.isEmpty {
                BovedaCard(padding: BovedaSpacing.medium) {
                    Text("No explicit policy rules attached to this identity.")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textSecondary)
                }
            } else {
                ForEach(Array(verification.whoami.policies.enumerated()), id: \.offset) { _, rule in
                    policyRuleCard(rule)
                }
            }
        }
    }

    private func policyRuleCard(_ rule: PolicyRule) -> some View {
        let isAllow = rule.effect == .allow
        let accentColor = isAllow ? BovedaColors.success : BovedaColors.danger
        let scopeText = [
            rule.projects.joined(separator: ", "),
            rule.environments.joined(separator: ", "),
            rule.paths.joined(separator: ", "),
        ].joined(separator: " / ")

        return HStack(spacing: 0) {
            Rectangle()
                .fill(accentColor)
                .frame(width: 3)

            VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                HStack(spacing: BovedaSpacing.small) {
                    BovedaBadge(
                        rule.effect.rawValue.uppercased(),
                        tone: isAllow ? .success : .danger,
                        isMonospace: true
                    )
                    Text(rule.actions.joined(separator: ", "))
                        .font(BovedaTypography.caption.weight(.medium))
                        .foregroundStyle(BovedaColors.textPrimary)
                }

                Text(scopeText)
                    .font(BovedaTypography.monoCaption)
                    .foregroundStyle(BovedaColors.textSecondary)
            }
            .padding(BovedaSpacing.medium)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(BovedaColors.surfaceSubtle)
        )
        .clipShape(RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous))
    }

    private var storageNotice: some View {
        BovedaBanner(
            tone: .info,
            title: "Stored in device Keychain",
            detail: "The client secret is locked to this device and your current Face ID. "
                + "Access tokens are never written to disk.",
            systemImage: "lock.shield"
        )
    }

    private var confirmActions: some View {
        VStack(spacing: BovedaSpacing.small) {
            Button {
                Task {
                    if let profile = await viewModel.confirmAndStore() {
                        onEnrolled(profile)
                    }
                }
            } label: {
                HStack(spacing: BovedaSpacing.small) {
                    if viewModel.isCompleting {
                        ProgressView()
                            .tint(BovedaColors.accentForeground)
                    } else {
                        Image(systemName: "faceid")
                    }
                    Text("Confirm & Store with Face ID")
                }
                .font(BovedaTypography.bodyStrong)
                .foregroundStyle(BovedaColors.accentForeground)
                .frame(maxWidth: .infinity, minHeight: 50)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                        .fill(BovedaColors.accent)
                )
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isCompleting)
            .accessibilityIdentifier("enroll-confirm-button")

            Button {
                viewModel.discardPendingPayload()
            } label: {
                Text("Discard this code")
                    .font(BovedaTypography.subheadlineStrong)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .frame(maxWidth: .infinity, minHeight: 44)
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isCompleting)
            .accessibilityIdentifier("enroll-discard-button")
        }
    }
}

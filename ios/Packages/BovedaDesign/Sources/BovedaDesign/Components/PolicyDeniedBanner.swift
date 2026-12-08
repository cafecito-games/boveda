// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Distinct 403 Forbidden presentation surfacing the policy evaluator's exact reason string.
public struct PolicyDeniedBanner: View {
    private let reason: String
    private let title: String
    private let statusCodeLabel: String
    private let actionSummary: String?
    private let actionTitle: String?
    private let onAction: (() -> Void)?

    public init(
        reason: String,
        title: String = "Policy denied",
        statusCodeLabel: String = "403 FORBIDDEN",
        actionSummary: String? = nil,
        actionTitle: String? = nil,
        onAction: (() -> Void)? = nil
    ) {
        self.reason = reason
        self.title = title
        self.statusCodeLabel = statusCodeLabel
        self.actionSummary = actionSummary
        self.actionTitle = actionTitle
        self.onAction = onAction
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            BovedaBadge(statusCodeLabel, tone: .danger, isMonospace: true)

            Text(title)
                .font(BovedaTypography.headline)
                .foregroundStyle(BovedaColors.textPrimary)

            Text(reason)
                .font(BovedaTypography.monoSubheadline)
                .foregroundStyle(BovedaColors.dangerSoft)
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
                .padding(BovedaSpacing.medium)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.groundDeep)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .strokeBorder(BovedaColors.danger.opacity(0.32), lineWidth: 1)
                )

            if let actionSummary, !actionSummary.isEmpty {
                Text(actionSummary)
                    .font(BovedaTypography.monoCaption)
                    .foregroundStyle(BovedaColors.textSecondary)
            }

            if let actionTitle, let onAction {
                Button(action: onAction) {
                    HStack(spacing: BovedaSpacing.xSmall) {
                        Image(systemName: "shield.lefthalf.filled")
                        Text(actionTitle)
                    }
                    .font(BovedaTypography.subheadlineStrong)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .frame(maxWidth: .infinity, minHeight: 42)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(BovedaColors.surfaceElevated)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(BovedaSpacing.large)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                .fill(BovedaColors.danger.opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                .strokeBorder(BovedaColors.danger.opacity(0.28), lineWidth: 1)
        )
    }
}

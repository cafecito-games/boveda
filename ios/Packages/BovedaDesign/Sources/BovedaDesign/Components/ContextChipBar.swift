// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Top bar displaying the active project and environment chips with a context switcher trigger.
public struct ContextChipBar<Trailing: View>: View {
    private let projectName: String
    private let environmentName: String
    private let isOnline: Bool
    private let onTapContext: () -> Void
    private let trailing: Trailing

    public init(
        projectName: String,
        environmentName: String,
        isOnline: Bool = true,
        onTapContext: @escaping () -> Void,
        @ViewBuilder trailing: () -> Trailing
    ) {
        self.projectName = projectName
        self.environmentName = environmentName
        self.isOnline = isOnline
        self.onTapContext = onTapContext
        self.trailing = trailing()
    }

    public var body: some View {
        HStack(spacing: BovedaSpacing.small) {
            Button(action: onTapContext) {
                HStack(spacing: BovedaSpacing.xSmall) {
                    Circle()
                        .fill(isOnline ? BovedaColors.success : BovedaColors.textTertiary)
                        .frame(width: 7, height: 7)

                    Text(projectName)
                        .font(BovedaTypography.subheadlineStrong)
                        .foregroundStyle(isOnline ? BovedaColors.textPrimary : BovedaColors.textSecondary)
                        .lineLimit(1)

                    Image(systemName: "chevron.down")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(BovedaColors.textSecondary)
                }
                .padding(.horizontal, 11)
                .frame(minHeight: 32)
                .background(
                    Capsule(style: .continuous)
                        .fill(BovedaColors.surfaceElevated)
                )
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Project \(projectName). Switch context")

            Button(action: onTapContext) {
                HStack(spacing: BovedaSpacing.xSmall) {
                    Text(environmentName)
                        .font(BovedaTypography.subheadlineStrong)
                        .foregroundStyle(isOnline ? BovedaColors.accent : BovedaColors.textSecondary)
                        .lineLimit(1)

                    Image(systemName: "chevron.down")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(isOnline ? BovedaColors.accent : BovedaColors.textTertiary)
                }
                .padding(.horizontal, 11)
                .frame(minHeight: 32)
                .background(
                    Capsule(style: .continuous)
                        .fill(isOnline ? BovedaColors.accent.opacity(0.14) : BovedaColors.surface)
                )
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(
                            isOnline ? BovedaColors.accent.opacity(0.35) : BovedaColors.hairline,
                            lineWidth: 1
                        )
                )
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Environment \(environmentName). Switch context")

            Spacer(minLength: BovedaSpacing.small)

            trailing
        }
    }
}

public extension ContextChipBar where Trailing == EmptyView {
    init(
        projectName: String,
        environmentName: String,
        isOnline: Bool = true,
        onTapContext: @escaping () -> Void
    ) {
        self.init(
            projectName: projectName,
            environmentName: environmentName,
            isOnline: isOnline,
            onTapContext: onTapContext
        ) {
            EmptyView()
        }
    }
}

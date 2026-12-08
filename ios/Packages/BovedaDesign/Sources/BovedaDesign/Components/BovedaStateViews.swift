// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Centered empty state view matching Boveda's restrained dark aesthetic.
public struct BovedaEmptyStateView: View {
    private let systemImage: String
    private let title: String
    private let message: String?
    private let actionTitle: String?
    private let action: (() -> Void)?

    public init(
        systemImage: String,
        title: String,
        message: String? = nil,
        actionTitle: String? = nil,
        action: (() -> Void)? = nil
    ) {
        self.systemImage = systemImage
        self.title = title
        self.message = message
        self.actionTitle = actionTitle
        self.action = action
    }

    public var body: some View {
        VStack(spacing: BovedaSpacing.medium) {
            ZStack {
                RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                    .fill(BovedaColors.surface)
                    .frame(width: 56, height: 56)
                    .overlay(
                        RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                            .strokeBorder(BovedaColors.hairline, lineWidth: 1)
                    )

                Image(systemName: systemImage)
                    .font(.system(size: 22, weight: .medium))
                    .foregroundStyle(BovedaColors.textSecondary)
            }

            VStack(spacing: BovedaSpacing.xSmall) {
                Text(title)
                    .font(BovedaTypography.headline)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .multilineTextAlignment(.center)

                if let message, !message.isEmpty {
                    Text(message)
                        .font(BovedaTypography.subheadline)
                        .foregroundStyle(BovedaColors.textSecondary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let actionTitle, let action {
                Button(action: action) {
                    Text(actionTitle)
                        .font(BovedaTypography.subheadlineStrong)
                        .foregroundStyle(BovedaColors.accentForeground)
                        .padding(.horizontal, BovedaSpacing.xLarge)
                        .frame(minHeight: 42)
                        .background(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .fill(BovedaColors.accent)
                        )
                }
                .buttonStyle(.plain)
                .padding(.top, BovedaSpacing.xxSmall)
            }
        }
        .padding(BovedaSpacing.xxLarge)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// Centered loading indicator styled for Boveda's dark surface.
public struct BovedaLoadingView: View {
    private let message: String?

    public init(_ message: String? = "Loading…") {
        self.message = message
    }

    public var body: some View {
        VStack(spacing: BovedaSpacing.medium) {
            ProgressView()
                .controlSize(.regular)
                .tint(BovedaColors.accent)

            if let message, !message.isEmpty {
                Text(message)
                    .font(BovedaTypography.subheadline)
                    .foregroundStyle(BovedaColors.textSecondary)
            }
        }
        .padding(BovedaSpacing.xxLarge)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

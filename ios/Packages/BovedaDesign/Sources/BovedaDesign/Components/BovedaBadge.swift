// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Compact pill badge for status indicators, HTTP codes, versions, encodings, and scopes.
public struct BovedaBadge: View {
    public enum Tone: String, CaseIterable, Hashable, Sendable {
        case accent
        case success
        case warning
        case danger
        case neutral

        public var foregroundColor: Color {
            switch self {
            case .accent:
                return BovedaColors.accent
            case .success:
                return BovedaColors.success
            case .warning:
                return BovedaColors.warning
            case .danger:
                return BovedaColors.danger
            case .neutral:
                return BovedaColors.textSecondary
            }
        }

        public var backgroundColor: Color {
            switch self {
            case .accent:
                return BovedaColors.accent.opacity(0.14)
            case .success:
                return BovedaColors.success.opacity(0.14)
            case .warning:
                return BovedaColors.warning.opacity(0.14)
            case .danger:
                return BovedaColors.danger.opacity(0.14)
            case .neutral:
                return BovedaColors.surfaceElevated
            }
        }

        public var borderColor: Color {
            switch self {
            case .accent:
                return BovedaColors.accent.opacity(0.32)
            case .success:
                return BovedaColors.success.opacity(0.30)
            case .warning:
                return BovedaColors.warning.opacity(0.32)
            case .danger:
                return BovedaColors.danger.opacity(0.32)
            case .neutral:
                return BovedaColors.hairline
            }
        }
    }

    private let text: String
    private let tone: Tone
    private let isMonospace: Bool
    private let systemImage: String?
    private let showStatusDot: Bool

    public init(
        _ text: String,
        tone: Tone = .neutral,
        isMonospace: Bool = false,
        systemImage: String? = nil,
        showStatusDot: Bool = false
    ) {
        self.text = text
        self.tone = tone
        self.isMonospace = isMonospace
        self.systemImage = systemImage
        self.showStatusDot = showStatusDot
    }

    public var body: some View {
        HStack(spacing: BovedaSpacing.xSmall) {
            if showStatusDot {
                Circle()
                    .fill(tone.foregroundColor)
                    .frame(width: 6, height: 6)
            }

            if let systemImage {
                Image(systemName: systemImage)
                    .font(.caption2.weight(.semibold))
            }

            Text(text)
                .font(isMonospace ? BovedaTypography.monoBadge : BovedaTypography.sectionHeader)
        }
        .foregroundStyle(tone.foregroundColor)
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(
            Capsule(style: .continuous)
                .fill(tone.backgroundColor)
        )
        .overlay(
            Capsule(style: .continuous)
                .strokeBorder(tone.borderColor, lineWidth: 1)
        )
    }
}

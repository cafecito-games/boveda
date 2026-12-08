// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Inline status banner supporting info, warning, danger, and offline tones.
public struct BovedaBanner: View {
    public enum Tone: String, CaseIterable, Hashable, Sendable {
        case info
        case warning
        case danger
        case offline

        public var defaultSystemImage: String {
            switch self {
            case .info:
                return "info.circle"
            case .warning:
                return "exclamationmark.triangle"
            case .danger:
                return "xmark.shield"
            case .offline:
                return "wifi.slash"
            }
        }

        public var iconColor: Color {
            switch self {
            case .info:
                return BovedaColors.accent
            case .warning, .offline:
                return BovedaColors.warning
            case .danger:
                return BovedaColors.danger
            }
        }

        public var titleColor: Color {
            switch self {
            case .info:
                return BovedaColors.textPrimary
            case .warning, .offline:
                return BovedaColors.warningSoft
            case .danger:
                return BovedaColors.dangerSoft
            }
        }

        public var detailColor: Color {
            switch self {
            case .info:
                return BovedaColors.textSecondary
            case .warning, .offline:
                return BovedaColors.warning.opacity(0.86)
            case .danger:
                return BovedaColors.dangerSoft.opacity(0.9)
            }
        }

        public var backgroundColor: Color {
            switch self {
            case .info:
                return BovedaColors.accent.opacity(0.08)
            case .warning, .offline:
                return BovedaColors.warning.opacity(0.10)
            case .danger:
                return BovedaColors.danger.opacity(0.08)
            }
        }

        public var borderColor: Color {
            switch self {
            case .info:
                return BovedaColors.accent.opacity(0.26)
            case .warning, .offline:
                return BovedaColors.warning.opacity(0.28)
            case .danger:
                return BovedaColors.danger.opacity(0.26)
            }
        }
    }

    private let tone: Tone
    private let title: String
    private let detail: String?
    private let systemImage: String
    private let actionTitle: String?
    private let action: (() -> Void)?

    public init(
        tone: Tone,
        title: String,
        detail: String? = nil,
        systemImage: String? = nil,
        actionTitle: String? = nil,
        action: (() -> Void)? = nil
    ) {
        self.tone = tone
        self.title = title
        self.detail = detail
        self.systemImage = systemImage ?? tone.defaultSystemImage
        self.actionTitle = actionTitle
        self.action = action
    }

    public var body: some View {
        HStack(alignment: .top, spacing: BovedaSpacing.medium) {
            Image(systemName: systemImage)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(tone.iconColor)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: BovedaSpacing.xxSmall) {
                Text(title)
                    .font(BovedaTypography.subheadlineStrong)
                    .foregroundStyle(tone.titleColor)

                if let detail, !detail.isEmpty {
                    Text(detail)
                        .font(BovedaTypography.caption)
                        .foregroundStyle(tone.detailColor)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if let actionTitle, let action {
                    Button(actionTitle, action: action)
                        .font(BovedaTypography.caption.weight(.semibold))
                        .foregroundStyle(tone.iconColor)
                        .padding(.top, BovedaSpacing.xxSmall)
                }
            }

            Spacer(minLength: 0)
        }
        .padding(BovedaSpacing.medium)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(tone.backgroundColor)
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .strokeBorder(tone.borderColor, lineWidth: 1)
        )
    }
}

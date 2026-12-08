// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Key-value metadata row that renders prose labels in system sans and values in sans or monospace.
public struct BovedaKeyValueRow: View {
    private let label: String
    private let value: String
    private let isMonospace: Bool
    private let valueColor: Color
    private let labelWidth: CGFloat?
    private let showsDivider: Bool

    public init(
        label: String,
        value: String,
        isMonospace: Bool = false,
        valueColor: Color = BovedaColors.textPrimary,
        labelWidth: CGFloat? = 92,
        showsDivider: Bool = false
    ) {
        self.label = label
        self.value = value
        self.isMonospace = isMonospace
        self.valueColor = valueColor
        self.labelWidth = labelWidth
        self.showsDivider = showsDivider
    }

    public var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: BovedaSpacing.medium) {
                Text(label)
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .frame(width: labelWidth, alignment: .leading)

                Text(value)
                    .font(isMonospace ? BovedaTypography.monoCaption : BovedaTypography.caption.weight(.medium))
                    .foregroundStyle(valueColor)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .padding(.vertical, 10)

            if showsDivider {
                Rectangle()
                    .fill(BovedaColors.hairline)
                    .frame(height: 1)
            }
        }
    }
}

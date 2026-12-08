// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Rounded surface container with hairline stroke matching Boveda's dark card treatment.
public struct BovedaCard<Content: View>: View {
    private let padding: CGFloat
    private let cornerRadius: CGFloat
    private let backgroundColor: Color
    private let borderColor: Color
    private let content: Content

    public init(
        padding: CGFloat = BovedaSpacing.large,
        cornerRadius: CGFloat = BovedaRadius.large,
        elevated: Bool = false,
        backgroundColor: Color? = nil,
        borderColor: Color? = nil,
        @ViewBuilder content: () -> Content
    ) {
        self.padding = padding
        self.cornerRadius = cornerRadius
        self.backgroundColor = backgroundColor ?? (elevated ? BovedaColors.surfaceElevated : BovedaColors.surface)
        self.borderColor = borderColor ?? BovedaColors.hairline
        self.content = content()
    }

    public var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(backgroundColor)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(borderColor, lineWidth: 1)
            )
    }
}

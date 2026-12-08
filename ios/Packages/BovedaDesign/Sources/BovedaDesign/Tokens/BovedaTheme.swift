// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Applies the dark-first Boveda `#0b1220` ground, accent tint, and primary text foreground.
public struct BovedaThemeModifier: ViewModifier {
    public let backgroundColor: Color

    public init(backgroundColor: Color = BovedaColors.ground) {
        self.backgroundColor = backgroundColor
    }

    public func body(content: Content) -> some View {
        content
            .foregroundStyle(BovedaColors.textPrimary)
            .tint(BovedaColors.accent)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(backgroundColor.ignoresSafeArea())
            .preferredColorScheme(.dark)
    }
}

public extension View {
    /// Applies the standard Boveda `#0b1220` ground and dark appearance to a screen container.
    func bovedaScreenBackground(color: Color = BovedaColors.ground) -> some View {
        modifier(BovedaThemeModifier(backgroundColor: color))
    }
}

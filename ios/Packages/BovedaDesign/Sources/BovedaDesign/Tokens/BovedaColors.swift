// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// RGB hex definition for a Boveda color token, kept inspectable for verification and testing.
public struct BovedaRGBColor: Equatable, Hashable, Sendable {
    public let hex: UInt32
    public let opacity: Double

    public init(hex: UInt32, opacity: Double = 1.0) {
        self.hex = hex & 0xFF_FFFF
        self.opacity = opacity
    }

    public var red: Double {
        Double((hex >> 16) & 0xFF) / 255.0
    }

    public var green: Double {
        Double((hex >> 8) & 0xFF) / 255.0
    }

    public var blue: Double {
        Double(hex & 0xFF) / 255.0
    }

    public var hexString: String {
        String(format: "#%06x", hex)
    }

    public var color: Color {
        Color(.sRGB, red: red, green: green, blue: blue, opacity: opacity)
    }
}

/// Core Boveda color palette carried from the Boveda TUI and iOS screen mockups.
public enum BovedaColors {
    public enum Tokens {
        public static let ground = BovedaRGBColor(hex: 0x0B1220)
        public static let groundDeep = BovedaRGBColor(hex: 0x060B14)
        public static let sheetBackground = BovedaRGBColor(hex: 0x121C2B)
        public static let surface = BovedaRGBColor(hex: 0xFFFFFF, opacity: 0.05)
        public static let surfaceElevated = BovedaRGBColor(hex: 0xFFFFFF, opacity: 0.08)
        public static let surfaceSubtle = BovedaRGBColor(hex: 0xFFFFFF, opacity: 0.04)
        public static let hairline = BovedaRGBColor(hex: 0xFFFFFF, opacity: 0.08)
        public static let hairlineStrong = BovedaRGBColor(hex: 0xFFFFFF, opacity: 0.14)
        public static let textPrimary = BovedaRGBColor(hex: 0xF8FAFC)
        public static let textSecondary = BovedaRGBColor(hex: 0x94A3B8)
        public static let textTertiary = BovedaRGBColor(hex: 0x64748B)
        public static let accent = BovedaRGBColor(hex: 0x38BDF8)
        public static let accentSoft = BovedaRGBColor(hex: 0x7DD3FC)
        public static let accentForeground = BovedaRGBColor(hex: 0x04121C)
        public static let success = BovedaRGBColor(hex: 0x34D399)
        public static let warning = BovedaRGBColor(hex: 0xFBBF24)
        public static let warningSoft = BovedaRGBColor(hex: 0xFCD34D)
        public static let danger = BovedaRGBColor(hex: 0xFB7185)
        public static let dangerSoft = BovedaRGBColor(hex: 0xFDA4AF)
    }

    public static let ground: Color = Tokens.ground.color
    public static let groundDeep: Color = Tokens.groundDeep.color
    public static let sheetBackground: Color = Tokens.sheetBackground.color
    public static let surface: Color = Tokens.surface.color
    public static let surfaceElevated: Color = Tokens.surfaceElevated.color
    public static let surfaceSubtle: Color = Tokens.surfaceSubtle.color
    public static let hairline: Color = Tokens.hairline.color
    public static let hairlineStrong: Color = Tokens.hairlineStrong.color
    public static let textPrimary: Color = Tokens.textPrimary.color
    public static let textSecondary: Color = Tokens.textSecondary.color
    public static let textTertiary: Color = Tokens.textTertiary.color
    public static let accent: Color = Tokens.accent.color
    public static let accentSoft: Color = Tokens.accentSoft.color
    public static let accentForeground: Color = Tokens.accentForeground.color
    public static let success: Color = Tokens.success.color
    public static let warning: Color = Tokens.warning.color
    public static let warningSoft: Color = Tokens.warningSoft.color
    public static let danger: Color = Tokens.danger.color
    public static let dangerSoft: Color = Tokens.dangerSoft.color
}

public extension Color {
    /// Creates an sRGB SwiftUI color from a 24-bit hex integer (for example `0x0B1220`).
    init(bovedaHex hex: UInt32, opacity: Double = 1.0) {
        self = BovedaRGBColor(hex: hex, opacity: opacity).color
    }
}

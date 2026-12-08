// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

@testable import BovedaDesign
import Foundation
import SwiftUI
import Testing

@Suite("BovedaDesign Tokens and Components")
struct BovedaDesignTests {
    @Test("Core hex color tokens match the Boveda palette")
    func coreColorHexTokens() {
        #expect(BovedaColors.Tokens.ground.hexString == "#0b1220")
        #expect(BovedaColors.Tokens.ground.opacity == 1.0)
        #expect(BovedaColors.Tokens.surface.hexString == "#ffffff")
        #expect(BovedaColors.Tokens.surface.opacity == 0.05)
        #expect(BovedaColors.Tokens.surfaceElevated.hexString == "#ffffff")
        #expect(BovedaColors.Tokens.surfaceElevated.opacity == 0.08)
        #expect(BovedaColors.Tokens.hairline.hexString == "#ffffff")
        #expect(BovedaColors.Tokens.hairline.opacity == 0.08)
        #expect(BovedaColors.Tokens.textPrimary.hexString == "#f8fafc")
        #expect(BovedaColors.Tokens.textSecondary.hexString == "#94a3b8")
        #expect(BovedaColors.Tokens.textTertiary.hexString == "#64748b")
        #expect(BovedaColors.Tokens.accent.hexString == "#38bdf8")
        #expect(BovedaColors.Tokens.success.hexString == "#34d399")
        #expect(BovedaColors.Tokens.warning.hexString == "#fbbf24")
        #expect(BovedaColors.Tokens.danger.hexString == "#fb7185")
    }

    @Test("BovedaRGBColor extracts normalized sRGB channels")
    func rgbChannelExtraction() {
        let accent = BovedaRGBColor(hex: 0x38BDF8)
        #expect(abs(accent.red - (0x38 / 255.0)) < 0.0001)
        #expect(abs(accent.green - (0xBD / 255.0)) < 0.0001)
        #expect(abs(accent.blue - (0xF8 / 255.0)) < 0.0001)
        #expect(accent.opacity == 1.0)
    }

    @Test("Spacing and corner radius scales are strictly increasing")
    func layoutScalesAreMonotonic() {
        let spacings = [
            BovedaSpacing.xxSmall,
            BovedaSpacing.xSmall,
            BovedaSpacing.small,
            BovedaSpacing.medium,
            BovedaSpacing.large,
            BovedaSpacing.xLarge,
            BovedaSpacing.xxLarge
        ]
        for index in 1..<spacings.count {
            #expect(spacings[index] > spacings[index - 1])
        }

        let radii = [
            BovedaRadius.xSmall,
            BovedaRadius.small,
            BovedaRadius.medium,
            BovedaRadius.large,
            BovedaRadius.sheet,
            BovedaRadius.pill
        ]
        for index in 1..<radii.count {
            #expect(radii[index] > radii[index - 1])
        }
    }

    @Test("QR code generator produces crisp scaled PNG image data")
    func qrCodeGenerationProducesPNG() {
        let payload = "bvd_sk_7f2ad41c9e0b8355fa6721cc4e90d18b"
        let cgImage = BovedaQRCodeGenerator.makeCGImage(from: payload, correctionLevel: .medium, scale: 8)
        #expect(cgImage != nil)
        #expect((cgImage?.width ?? 0) >= 160)
        #expect((cgImage?.height ?? 0) >= 160)
        #expect(cgImage?.width == cgImage?.height)

        let pngData = BovedaQRCodeGenerator.makePNGData(from: payload, correctionLevel: .high, scale: 8)
        #expect(pngData != nil)
        #expect((pngData?.count ?? 0) > 100)

        let pngSignature = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        #expect(pngData?.prefix(8) == pngSignature)
    }

    @Test("QR code generator rejects empty payload and invalid scales")
    func qrCodeGenerationRejectsInvalidInputs() {
        #expect(BovedaQRCodeGenerator.makeCGImage(from: "") == nil)
        #expect(BovedaQRCodeGenerator.makePNGData(from: "") == nil)
        #expect(BovedaQRCodeGenerator.makeCGImage(from: "boveda", scale: 0) == nil)
        #expect(BovedaQRCodeGenerator.makeCGImage(from: "boveda", scale: -4) == nil)
    }

    @Test("DangerConfirm validation requires exact match when confirmation text is specified")
    func dangerConfirmValidation() {
        #expect(DangerConfirmValidation.canConfirm(input: "", requiredText: nil))
        #expect(DangerConfirmValidation.canConfirm(input: "", requiredText: ""))
        #expect(!DangerConfirmValidation.canConfirm(input: "", requiredText: "production"))
        #expect(!DangerConfirmValidation.canConfirm(input: "producti", requiredText: "production"))
        #expect(!DangerConfirmValidation.canConfirm(input: "Production", requiredText: "production"))
        #expect(!DangerConfirmValidation.canConfirm(input: "production ", requiredText: "production"))
        #expect(DangerConfirmValidation.canConfirm(input: "production", requiredText: "production"))
    }

    @Test("Badge and banner tones enumerate all semantic variants")
    func badgeAndBannerTones() {
        let expectedBadgeTones: Set<BovedaBadge.Tone> = [.accent, .success, .warning, .danger, .neutral]
        #expect(Set(BovedaBadge.Tone.allCases) == expectedBadgeTones)

        let expectedBannerTones: Set<BovedaBanner.Tone> = [.info, .warning, .danger, .offline]
        #expect(Set(BovedaBanner.Tone.allCases) == expectedBannerTones)

        for tone in BovedaBanner.Tone.allCases {
            #expect(!tone.defaultSystemImage.isEmpty)
        }
    }

    @Test("Public SwiftUI components initialize cleanly")
    func publicComponentsInitialize() {
        _ = BovedaCard { Text("Card body") }
        _ = BovedaBadge("403 FORBIDDEN", tone: .danger, isMonospace: true)
        _ = BovedaBadge("admin api", tone: .success, isMonospace: true, showStatusDot: true)
        _ = BovedaSectionHeader("Secrets")
        _ = BovedaSectionHeader("Secrets") { Text("4") }
        _ = BovedaBanner(tone: .warning, title: "Conflict", detail: "Version mismatch", actionTitle: "Reload") {}
        _ = BovedaKeyValueRow(label: "Path", value: "/database", isMonospace: true, showsDivider: true)
        _ = ContextChipBar(projectName: "boveda-prod", environmentName: "production") {}
        _ = PolicyDeniedBanner(reason: "identity is denied write on /billing/** in production")
        _ = OfflineReadOnlyBanner(cachedDescription: "14 minutes ago")
        _ = DangerConfirmSheet(
            title: "Delete environment",
            targetLabel: "boveda-prod / production",
            consequences: ["128 secrets are destroyed."],
            requiredConfirmationText: "production",
            confirmButtonTitle: "Delete with Face ID",
            onConfirm: {}
        )
        _ = QRCodeView(payload: "boveda://enroll?token=example")
        _ = BovedaEmptyStateView(systemImage: "lock", title: "No secrets")
        _ = BovedaLoadingView("Loading vault…")
        _ = Text("Screen").bovedaScreenBackground()
    }
}

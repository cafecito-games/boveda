// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation
import ImageIO
import SwiftUI
import UniformTypeIdentifiers

/// CoreImage-based QR code rasterizer producing crisp nearest-neighbor images without UIKit dependencies.
public enum BovedaQRCodeGenerator {
    public enum CorrectionLevel: String, CaseIterable, Hashable, Sendable {
        case low = "L"
        case medium = "M"
        case quartile = "Q"
        case high = "H"
    }

    private static let context = CIContext(options: [.useSoftwareRenderer: false])

    /// Generates a scaled nearest-neighbor `CGImage` for `payload`, or `nil` if `payload` is empty or encoding fails.
    public static func makeCGImage(
        from payload: String,
        correctionLevel: CorrectionLevel = .medium,
        scale: CGFloat = 10
    ) -> CGImage? {
        guard !payload.isEmpty, scale > 0, let data = payload.data(using: .utf8) else {
            return nil
        }

        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = correctionLevel.rawValue

        guard let outputImage = filter.outputImage else {
            return nil
        }

        let scaledImage = outputImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        return context.createCGImage(scaledImage, from: scaledImage.extent)
    }

    /// Generates PNG-encoded bytes for `payload`, or `nil` if `payload` is empty or encoding fails.
    public static func makePNGData(
        from payload: String,
        correctionLevel: CorrectionLevel = .medium,
        scale: CGFloat = 10
    ) -> Data? {
        guard let cgImage = makeCGImage(from: payload, correctionLevel: correctionLevel, scale: scale) else {
            return nil
        }

        let mutableData = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(
            mutableData,
            UTType.png.identifier as CFString,
            1,
            nil
        ) else {
            return nil
        }

        CGImageDestinationAddImage(destination, cgImage, nil)
        guard CGImageDestinationFinalize(destination) else {
            return nil
        }

        return mutableData as Data
    }
}

/// Renders a crisp nearest-neighbor QR code surrounded by an unclipped pure-white quiet zone.
public struct QRCodeView: View {
    private let payload: String
    private let correctionLevel: BovedaQRCodeGenerator.CorrectionLevel
    private let size: CGFloat
    private let quietZonePadding: CGFloat
    private let accessibilityLabelText: String

    public init(
        payload: String,
        correctionLevel: BovedaQRCodeGenerator.CorrectionLevel = .medium,
        size: CGFloat = 220,
        quietZonePadding: CGFloat = 16,
        accessibilityLabel: String = "QR code"
    ) {
        self.payload = payload
        self.correctionLevel = correctionLevel
        self.size = size
        self.quietZonePadding = quietZonePadding
        self.accessibilityLabelText = accessibilityLabel
    }

    public var body: some View {
        Group {
            if let cgImage = BovedaQRCodeGenerator.makeCGImage(
                from: payload,
                correctionLevel: correctionLevel
            ) {
                Image(decorative: cgImage, scale: 1.0)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: size, height: size)
                    .padding(quietZonePadding)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                            .fill(Color.white)
                    )
                    .accessibilityLabel(accessibilityLabelText)
            } else {
                VStack(spacing: BovedaSpacing.small) {
                    Image(systemName: "qrcode")
                        .font(.system(size: 28, weight: .medium))
                        .foregroundStyle(BovedaColors.textTertiary)
                    Text("Unable to render QR code")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textSecondary)
                }
                .frame(width: size + quietZonePadding * 2, height: size + quietZonePadding * 2)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                        .fill(BovedaColors.surface)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                        .strokeBorder(BovedaColors.hairline, lineWidth: 1)
                )
            }
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import Foundation
import SwiftUI

/// Reveal-once presentation for a newly minted client secret using QR hand-off instead of clipboard copy.
///
/// Clears the in-memory secret on dismiss and whenever `scenePhase` leaves `.active`.
public struct ClientSecretRevealSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    private let identityName: String
    private let mintedSecret: MintedClientSecret
    private let onClear: () -> Void

    @State private var isQRVisible = true

    public init(
        identityName: String,
        mintedSecret: MintedClientSecret,
        onClear: @escaping () -> Void
    ) {
        self.identityName = identityName
        self.mintedSecret = mintedSecret
        self.onClear = onClear
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                headerSection
                qrHandOffSection
                warningListSection
                dismissButton
            }
            .padding(.horizontal, BovedaSpacing.xLarge)
            .padding(.vertical, BovedaSpacing.xLarge)
        }
        .background(BovedaColors.ground.ignoresSafeArea())
        .foregroundStyle(BovedaColors.textPrimary)
        .preferredColorScheme(.dark)
        .privacySensitive()
        .onDisappear {
            onClear()
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                onClear()
                dismiss()
            }
        }
    }

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaBadge("SHOWN ONCE", tone: .warning, isMonospace: true)

            Text("New client secret")
                .font(BovedaTypography.title)
                .foregroundStyle(BovedaColors.textPrimary)

            Text(identityName)
                .font(BovedaTypography.monoSubheadline)
                .foregroundStyle(BovedaColors.textSecondary)
        }
    }

    private var qrHandOffSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            HStack {
                Text("QR HAND-OFF")
                    .font(BovedaTypography.sectionHeader)
                    .tracking(0.8)
                    .foregroundStyle(BovedaColors.warning)

                Spacer()

                Button(isQRVisible ? "Hide QR" : "Show QR") {
                    isQRVisible.toggle()
                }
                .font(BovedaTypography.caption.weight(.semibold))
                .foregroundStyle(BovedaColors.accent)
            }

            if isQRVisible {
                HStack {
                    Spacer()
                    mintedSecret.clientSecret.withRawValue { rawSecret in
                        QRCodeView(
                            payload: rawSecret,
                            size: 210,
                            accessibilityLabel: "Newly minted client secret QR code"
                        )
                    }
                    Spacer()
                }
            }

            BovedaKeyValueRow(
                label: "Client ID",
                value: mintedSecret.clientID,
                isMonospace: true,
                showsDivider: true
            )
            BovedaKeyValueRow(
                label: "Prefix",
                value: "\(mintedSecret.prefix)…",
                isMonospace: true,
                showsDivider: false
            )

            Text(
                "Boveda stores only an Argon2id hash of this credential. "
                    + "Scan the QR code directly from the destination machine — clipboard copy is disabled."
            )
            .font(BovedaTypography.caption)
            .foregroundStyle(BovedaColors.warningSoft.opacity(0.9))
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(BovedaSpacing.large)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                .fill(BovedaColors.warning.opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                .strokeBorder(BovedaColors.warning.opacity(0.28), lineWidth: 1)
        )
    }

    private var warningListSection: some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                warningRow(
                    "This screen is marked privacy-sensitive and cleared whenever the app leaves the foreground."
                )
                warningRow("Nothing here is written to the Keychain, clipboard, or metadata cache.")
                warningRow("The mint event was recorded in the audit log without the secret value.")
            }
        }
    }

    private func warningRow(_ text: String) -> some View {
        HStack(alignment: .top, spacing: BovedaSpacing.small) {
            Image(systemName: "info.circle")
                .font(.caption)
                .foregroundStyle(BovedaColors.textSecondary)
                .padding(.top, 2)

            Text(text)
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var dismissButton: some View {
        Button {
            onClear()
            dismiss()
        } label: {
            Text("I have saved it")
                .font(BovedaTypography.bodyStrong)
                .foregroundStyle(BovedaColors.textPrimary)
                .frame(maxWidth: .infinity, minHeight: 50)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.surfaceElevated)
                )
        }
        .buttonStyle(.plain)
    }
}

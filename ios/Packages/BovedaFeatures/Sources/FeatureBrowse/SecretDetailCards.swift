// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import SwiftUI

struct SecretValueSectionView: View {
    let viewModel: SecretDetailViewModel

    var body: some View {
        if viewModel.isRevealed {
            revealedValueCard
        } else {
            maskedValueCard
        }
    }

    private var maskedValueCard: some View {
        BovedaCard(padding: BovedaSpacing.large) {
            VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
                BovedaSectionHeader("Value")

                Text("••••••••••••••••")
                    .font(BovedaTypography.monoTitle)
                    .tracking(3)
                    .foregroundStyle(BovedaColors.textTertiary)
                    .accessibilityIdentifier("secret-masked-placeholder")

                Button {
                    Task {
                        await viewModel.reveal()
                    }
                } label: {
                    HStack(spacing: BovedaSpacing.small) {
                        if viewModel.isRevealing {
                            ProgressView()
                                .tint(BovedaColors.accent)
                        } else {
                            Image(systemName: "faceid")
                        }
                        Text("Reveal with Face ID")
                    }
                    .font(BovedaTypography.bodyStrong)
                    .foregroundStyle(viewModel.isOffline ? BovedaColors.textTertiary : BovedaColors.accent)
                    .frame(maxWidth: .infinity, minHeight: 46)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(
                                viewModel.isOffline
                                    ? BovedaColors.surfaceSubtle
                                    : BovedaColors.accent.opacity(0.15)
                            )
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .strokeBorder(
                                viewModel.isOffline
                                    ? BovedaColors.hairline
                                    : BovedaColors.accent.opacity(0.32),
                                lineWidth: 1
                            )
                    )
                }
                .buttonStyle(.plain)
                .disabled(viewModel.isOffline || viewModel.isRevealing)
                .accessibilityIdentifier("secret-reveal-button")

                Text("Fetched on demand. Never written to this device.")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            }
        }
    }

    private var revealedValueCard: some View {
        BovedaCard(
            padding: BovedaSpacing.large,
            backgroundColor: BovedaColors.accent.opacity(0.07),
            borderColor: BovedaColors.accent.opacity(0.28)
        ) {
            VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
                HStack {
                    Text(
                        "VALUE · V\(viewModel.metadata.version) · \(viewModel.displayedByteCount) BYTES"
                    )
                    .font(BovedaTypography.sectionHeader)
                    .tracking(0.8)
                    .foregroundStyle(BovedaColors.accent)

                    Spacer()

                    Button("Hide") {
                        viewModel.clearRevealedValue()
                    }
                    .font(BovedaTypography.subheadlineStrong)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .accessibilityIdentifier("secret-hide-button")
                }

                revealedPayloadBox
                copyButton

                if let confirmation = viewModel.copyConfirmationMessage {
                    HStack(spacing: BovedaSpacing.xSmall) {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(BovedaColors.success)
                        Text(confirmation)
                            .font(BovedaTypography.caption)
                            .foregroundStyle(BovedaColors.success)
                    }
                    .accessibilityIdentifier("secret-copy-confirmation")
                }
            }
        }
    }

    @ViewBuilder
    private var revealedPayloadBox: some View {
        if viewModel.isBinaryValue {
            VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                HStack(spacing: BovedaSpacing.small) {
                    BovedaBadge("BASE64 · BINARY", tone: .warning, isMonospace: true)
                    Text("\(viewModel.displayedByteCount) bytes")
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(BovedaColors.textPrimary)
                }

                Text(
                    "Binary payload encoded as base64. Raw bytes are not rendered as text; "
                        + "copy to clipboard to transfer safely."
                )
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textSecondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(BovedaSpacing.medium)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .fill(BovedaColors.groundDeep)
            )
            .accessibilityIdentifier("secret-binary-value-indicator")
        } else if let plaintext = viewModel.revealedUTF8Text {
            Text(plaintext)
                .font(BovedaTypography.monoSubheadline)
                .foregroundStyle(BovedaColors.accentSoft)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(BovedaSpacing.medium)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.groundDeep)
                )
                .accessibilityIdentifier("secret-revealed-value")
        }
    }

    private var copyButton: some View {
        Button {
            Task {
                await viewModel.copyRevealedValue()
            }
        } label: {
            HStack(spacing: BovedaSpacing.small) {
                Image(systemName: "doc.on.doc")
                Text(viewModel.isBinaryValue ? "Copy Base64 Value" : "Copy")
            }
            .font(BovedaTypography.bodyStrong)
            .foregroundStyle(BovedaColors.accentForeground)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .fill(BovedaColors.accent)
            )
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("secret-copy-button")
    }
}

struct SecretSecurityGuaranteesCard: View {
    var body: some View {
        BovedaCard(padding: BovedaSpacing.medium, backgroundColor: BovedaColors.surfaceSubtle) {
            VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                guaranteeRow("Clears when the app leaves the foreground, keeping it out of the app switcher.")
                guaranteeRow("Copies expire from the clipboard after 60s and never sync via Universal Clipboard.")
                guaranteeRow("Held in memory only — secret values are never persisted to disk.")
            }
        }
    }

    private func guaranteeRow(_ text: String) -> some View {
        HStack(alignment: .top, spacing: BovedaSpacing.small) {
            Image(systemName: "checkmark")
                .font(.caption.weight(.bold))
                .foregroundStyle(BovedaColors.success)
                .padding(.top, 2)
            Text(text)
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textSecondary)
        }
    }
}

struct SecretMetadataCardView: View {
    let metadata: SecretMetadata

    var body: some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            VStack(spacing: 0) {
                BovedaKeyValueRow(
                    label: "Path",
                    value: metadata.path.rawValue,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Version",
                    value: "v\(metadata.version)",
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Size",
                    value: "\(metadata.byteLength) bytes",
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "SHA256",
                    value: metadata.sha256,
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Content type",
                    value: metadata.contentType ?? "—",
                    isMonospace: true,
                    showsDivider: true
                )
                if let notes = metadata.notes, !notes.isEmpty {
                    BovedaKeyValueRow(
                        label: "Notes",
                        value: notes,
                        isMonospace: false,
                        showsDivider: true
                    )
                }
                BovedaKeyValueRow(
                    label: "Updated",
                    value: "\(metadata.updatedAt.formatted(date: .abbreviated, time: .shortened)) "
                        + "by \(metadata.updatedBy)",
                    isMonospace: false,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Created",
                    value: "\(metadata.createdAt.formatted(date: .abbreviated, time: .shortened)) "
                        + "by \(metadata.createdBy)",
                    isMonospace: false,
                    showsDivider: false
                )
            }
        }
    }
}

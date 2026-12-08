// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import SwiftUI

/// Explicit `409 Conflict` resolution sheet presenting the server's latest version alongside
/// the user's in-memory pending edit without ever offering a silent blind overwrite.
public struct WriteConflictSheet: View {
    private let secretName: String
    private let conflict: WriteConflictState
    private let pendingUTF8Preview: String?
    private let onReviewAndReload: () -> Void
    private let onDiscardPendingEdit: () -> Void

    public init(
        secretName: String,
        conflict: WriteConflictState,
        pendingUTF8Preview: String?,
        onReviewAndReload: @escaping () -> Void,
        onDiscardPendingEdit: @escaping () -> Void
    ) {
        self.secretName = secretName
        self.conflict = conflict
        self.pendingUTF8Preview = pendingUTF8Preview
        self.onReviewAndReload = onReviewAndReload
        self.onDiscardPendingEdit = onDiscardPendingEdit
    }

    public var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                    headerSection
                    serverVersionCard
                    pendingEditCard
                    inMemoryNotice
                }
                .padding(.horizontal, BovedaSpacing.screenHorizontal)
                .padding(.top, BovedaSpacing.xLarge)
                .padding(.bottom, BovedaSpacing.xLarge)
            }

            actionsSection
                .padding(.horizontal, BovedaSpacing.screenHorizontal)
                .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground(color: BovedaColors.sheetBackground)
    }

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaBadge("409 CONFLICT", tone: .warning, isMonospace: true)

            Text("Someone wrote first")
                .font(BovedaTypography.title)
                .foregroundStyle(BovedaColors.textPrimary)

            Text(conflictSummaryText)
                .font(BovedaTypography.subheadline)
                .foregroundStyle(BovedaColors.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var conflictSummaryText: String {
        if let serverVersion = conflict.resolvedServerVersion {
            return "You edited \(secretName) from v\(conflict.expectedVersion), "
                + "but v\(serverVersion) already exists on the server. Nothing was overwritten."
        }
        return "You edited \(secretName) from v\(conflict.expectedVersion), "
            + "but a newer version already exists on the server. Nothing was overwritten."
    }

    private var serverVersionCard: some View {
        BovedaCard(padding: BovedaSpacing.large) {
            VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                HStack {
                    BovedaSectionHeader("Now on the server")
                    if let serverVersion = conflict.resolvedServerVersion {
                        BovedaBadge("v\(serverVersion)", tone: .warning, isMonospace: true)
                    }
                }

                if let latest = conflict.latestServerMetadata {
                    Text(
                        "\(latest.updatedBy) · \(latest.byteLength) bytes · "
                            + "\(latest.updatedAt.formatted(date: .abbreviated, time: .shortened))"
                    )
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textSecondary)

                    BovedaKeyValueRow(
                        label: "SHA256",
                        value: String(latest.sha256.prefix(16)) + "…",
                        isMonospace: true,
                        labelWidth: 72,
                        showsDivider: false
                    )
                } else {
                    Text("Latest version metadata could not be fetched; reload before writing again.")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textSecondary)
                }

                HStack {
                    Text("••••••••••••")
                        .font(BovedaTypography.monoBody)
                        .tracking(2.5)
                        .foregroundStyle(BovedaColors.textTertiary)
                    Spacer()
                    Text("Masked")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
                .padding(BovedaSpacing.medium)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                        .fill(BovedaColors.groundDeep)
                )
            }
        }
    }

    private var pendingEditCard: some View {
        BovedaCard(
            padding: BovedaSpacing.large,
            backgroundColor: BovedaColors.accent.opacity(0.07),
            borderColor: BovedaColors.accent.opacity(0.28)
        ) {
            VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                HStack {
                    BovedaSectionHeader("Your pending edit")
                    Text("in memory only")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }

                Text("\(conflict.pendingEncoding.rawValue) · \(conflict.pendingByteCount) bytes")
                    .font(BovedaTypography.monoCaption)
                    .foregroundStyle(BovedaColors.textSecondary)

                Group {
                    if conflict.pendingEncoding == .base64 {
                        Text("Base64 binary payload (\(conflict.pendingByteCount) bytes)")
                            .font(BovedaTypography.monoCaption)
                            .foregroundStyle(BovedaColors.warningSoft)
                    } else if let preview = pendingUTF8Preview, !preview.isEmpty {
                        Text(preview)
                            .font(BovedaTypography.monoCaption)
                            .foregroundStyle(BovedaColors.accentSoft)
                            .lineLimit(6)
                    } else {
                        Text("Pending value (\(conflict.pendingByteCount) bytes)")
                            .font(BovedaTypography.monoCaption)
                            .foregroundStyle(BovedaColors.accentSoft)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(BovedaSpacing.medium)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                        .fill(BovedaColors.groundDeep)
                )
            }
        }
    }

    private var inMemoryNotice: some View {
        BovedaBanner(
            tone: .info,
            title: "No blind overwrites",
            detail: "Your edit lives in memory only. Reload the latest version metadata to review "
                + "before saving again, or discard your pending edit."
        )
    }

    private var actionsSection: some View {
        VStack(spacing: BovedaSpacing.small) {
            Button(action: onReviewAndReload) {
                Text("Review & Reload Server Version")
                    .font(BovedaTypography.bodyStrong)
                    .foregroundStyle(BovedaColors.accentForeground)
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(BovedaColors.accent)
                    )
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("conflict-reload-button")

            Button(action: onDiscardPendingEdit) {
                Text("Discard Pending Edit")
                    .font(BovedaTypography.bodyStrong)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .frame(maxWidth: .infinity, minHeight: 46)
                    .overlay(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                    )
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("conflict-discard-button")
        }
    }
}

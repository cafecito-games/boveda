// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Validation rules for destructive confirmation prompts.
public enum DangerConfirmValidation {
    /// Returns true when the confirmation button may be enabled.
    /// If `requiredText` is provided and non-empty, `input` must match it exactly.
    public static func canConfirm(input: String, requiredText: String?) -> Bool {
        guard let requiredText, !requiredText.isEmpty else {
            return true
        }
        return input == requiredText
    }
}

/// Destructive confirmation sheet listing consequences, optional exact-slug typing gate,
/// and a biometric confirmation CTA backed by an async action handler.
public struct DangerConfirmSheet: View {
    @Environment(\.dismiss) private var dismiss

    private let title: String
    private let targetLabel: String?
    private let consequences: [String]
    private let requiredConfirmationText: String?
    private let confirmButtonTitle: String
    private let cancelButtonTitle: String
    private let onConfirm: () async throws -> Void
    private let onCancel: (() -> Void)?

    @State private var confirmationInput = ""
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    public init(
        title: String,
        targetLabel: String? = nil,
        consequences: [String],
        requiredConfirmationText: String? = nil,
        confirmButtonTitle: String = "Confirm with Face ID",
        cancelButtonTitle: String = "Cancel",
        onConfirm: @escaping () async throws -> Void,
        onCancel: (() -> Void)? = nil
    ) {
        self.title = title
        self.targetLabel = targetLabel
        self.consequences = consequences
        self.requiredConfirmationText = requiredConfirmationText
        self.confirmButtonTitle = confirmButtonTitle
        self.cancelButtonTitle = cancelButtonTitle
        self.onConfirm = onConfirm
        self.onCancel = onCancel
    }

    private var isConfirmEnabled: Bool {
        !isSubmitting && DangerConfirmValidation.canConfirm(
            input: confirmationInput,
            requiredText: requiredConfirmationText
        )
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                headerSection

                if !consequences.isEmpty {
                    consequencesSection
                }

                if let requiredConfirmationText, !requiredConfirmationText.isEmpty {
                    confirmationInputSection(requiredText: requiredConfirmationText)
                }

                if let errorMessage {
                    BovedaBanner(tone: .danger, title: "Action failed", detail: errorMessage)
                }

                actionsSection
            }
            .padding(.horizontal, BovedaSpacing.xLarge)
            .padding(.vertical, BovedaSpacing.xLarge)
        }
        .background(BovedaColors.sheetBackground.ignoresSafeArea())
        .foregroundStyle(BovedaColors.textPrimary)
        .preferredColorScheme(.dark)
    }

    private var headerSection: some View {
        HStack(alignment: .top, spacing: BovedaSpacing.medium) {
            ZStack {
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .fill(BovedaColors.danger.opacity(0.14))
                    .frame(width: 40, height: 40)

                Image(systemName: "exclamationmark.triangle")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(BovedaColors.danger)
            }

            VStack(alignment: .leading, spacing: BovedaSpacing.xxSmall) {
                Text(title)
                    .font(BovedaTypography.title)
                    .foregroundStyle(BovedaColors.textPrimary)

                if let targetLabel, !targetLabel.isEmpty {
                    Text(targetLabel)
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(BovedaColors.textSecondary)
                }
            }
        }
    }

    private var consequencesSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            ForEach(Array(consequences.enumerated()), id: \.offset) { _, line in
                HStack(alignment: .top, spacing: BovedaSpacing.small) {
                    Text("—")
                        .font(BovedaTypography.caption.weight(.semibold))
                        .foregroundStyle(BovedaColors.danger)

                    Text(line)
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.dangerSoft)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(BovedaSpacing.medium)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(BovedaColors.danger.opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .strokeBorder(BovedaColors.danger.opacity(0.24), lineWidth: 1)
        )
    }

    private func confirmationInputSection(requiredText: String) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            HStack(spacing: BovedaSpacing.xxSmall) {
                Text("TYPE")
                    .font(BovedaTypography.sectionHeader)
                    .tracking(0.8)
                    .foregroundStyle(BovedaColors.textTertiary)
                Text(requiredText)
                    .font(BovedaTypography.monoCaption)
                    .foregroundStyle(BovedaColors.textPrimary)
                Text("TO CONFIRM")
                    .font(BovedaTypography.sectionHeader)
                    .tracking(0.8)
                    .foregroundStyle(BovedaColors.textTertiary)
            }

            TextField(requiredText, text: $confirmationInput)
                .font(BovedaTypography.monoBody)
                .foregroundStyle(BovedaColors.textPrimary)
                .autocorrectionDisabled(true)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .padding(.horizontal, BovedaSpacing.medium)
                .frame(minHeight: 46)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.groundDeep)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .strokeBorder(
                            isConfirmEnabled ? BovedaColors.danger : BovedaColors.danger.opacity(0.4),
                            lineWidth: 1
                        )
                )
        }
    }

    private var actionsSection: some View {
        VStack(spacing: BovedaSpacing.small) {
            Button {
                submitConfirmation()
            } label: {
                HStack(spacing: BovedaSpacing.small) {
                    if isSubmitting {
                        ProgressView()
                            .tint(BovedaColors.textPrimary)
                    } else {
                        Image(systemName: "faceid")
                    }
                    Text(confirmButtonTitle)
                }
                .font(BovedaTypography.bodyStrong)
                .foregroundStyle(isConfirmEnabled ? BovedaColors.textPrimary : BovedaColors.textPrimary.opacity(0.42))
                .frame(maxWidth: .infinity, minHeight: 50)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(isConfirmEnabled ? BovedaColors.danger : BovedaColors.danger.opacity(0.22))
                )
            }
            .buttonStyle(.plain)
            .disabled(!isConfirmEnabled)

            Button {
                if let onCancel {
                    onCancel()
                } else {
                    dismiss()
                }
            } label: {
                Text(cancelButtonTitle)
                    .font(BovedaTypography.bodyStrong)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .frame(maxWidth: .infinity, minHeight: 44)
            }
            .buttonStyle(.plain)
            .disabled(isSubmitting)
        }
    }

    private func submitConfirmation() {
        guard isConfirmEnabled else { return }
        isSubmitting = true
        errorMessage = nil

        Task {
            do {
                try await onConfirm()
                isSubmitting = false
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                isSubmitting = false
            }
        }
    }
}

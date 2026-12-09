// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaDesign
import SwiftUI

struct EnrollmentScannerStepView: View {
    let viewModel: EnrollmentViewModel
    @Binding var isTorchEnabled: Bool

    var body: some View {
        VStack(spacing: BovedaSpacing.large) {
            topBar
            Spacer(minLength: 0)
            scannerFrame
            instructions
            EnrollmentFeedbackBanners(viewModel: viewModel)
                .padding(.horizontal, BovedaSpacing.screenHorizontal)
            if viewModel.hasBlockedScan {
                Button {
                    viewModel.retryScanning()
                } label: {
                    Text("Scan Again")
                        .font(BovedaTypography.subheadlineStrong)
                        .foregroundStyle(BovedaColors.accent)
                        .padding(.horizontal, BovedaSpacing.large)
                        .frame(minHeight: 40)
                        .background(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .fill(BovedaColors.surfaceElevated)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("enroll-scan-retry-button")
            }
            Spacer(minLength: 0)
            bearerWarningBanner
        }
        .background(BovedaColors.groundDeep.ignoresSafeArea())
    }

    private var topBar: some View {
        HStack {
            Button("Cancel") {
                isTorchEnabled = false
                viewModel.returnToWelcome()
            }
            .font(BovedaTypography.bodyStrong)
            .foregroundStyle(BovedaColors.accent)
            .accessibilityIdentifier("enroll-scan-cancel-button")

            Spacer()

            Button("Paste Payload") {
                isTorchEnabled = false
                viewModel.openPasteSheet()
            }
            .font(BovedaTypography.subheadlineStrong)
            .foregroundStyle(BovedaColors.textSecondary)
            .accessibilityIdentifier("enroll-scan-paste-button")

            #if os(iOS)
            Button {
                isTorchEnabled.toggle()
            } label: {
                Image(systemName: isTorchEnabled ? "bolt.fill" : "bolt")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(isTorchEnabled ? BovedaColors.warning : BovedaColors.textPrimary)
                    .frame(width: 36, height: 36)
                    .background(Circle().fill(BovedaColors.surfaceElevated))
                    .overlay(Circle().strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Toggle torch")
            #endif
        }
        .padding(.horizontal, BovedaSpacing.screenHorizontal)
        .padding(.top, BovedaSpacing.large)
    }

    private var scannerFrame: some View {
        ZStack {
            QRCodeScannerView(
                isTorchEnabled: isTorchEnabled,
                isPaused: viewModel.isVerifying,
                onCodeScanned: { @MainActor payload in
                    Task {
                        await viewModel.handleScannedCode(payload)
                    }
                },
                onFallbackToPaste: {
                    viewModel.openPasteSheet()
                }
            )
            .frame(width: 268, height: 268)

            if viewModel.isVerifying {
                RoundedRectangle(cornerRadius: BovedaRadius.sheet, style: .continuous)
                    .fill(BovedaColors.groundDeep.opacity(0.85))
                    .frame(width: 268, height: 268)
                    .overlay(BovedaLoadingView("Verifying server…"))
            }
        }
    }

    private var instructions: some View {
        VStack(spacing: BovedaSpacing.xSmall) {
            Text("Point at the enrollment code")
                .font(BovedaTypography.title)
                .foregroundStyle(BovedaColors.textPrimary)

            Text("Printed by boveda identity provision --qr on your workstation.")
                .font(BovedaTypography.subheadline)
                .foregroundStyle(BovedaColors.textSecondary)
                .multilineTextAlignment(.center)
        }
        .padding(.horizontal, BovedaSpacing.xxLarge)
    }

    private var bearerWarningBanner: some View {
        BovedaBanner(
            tone: .warning,
            title: "Bearer credential — do not screenshot",
            detail: "The code carries a client secret. Don't screenshot it, and let it expire if you don't scan it."
        )
        .padding(.horizontal, BovedaSpacing.screenHorizontal)
        .padding(.bottom, BovedaSpacing.xxLarge)
    }
}

struct EnrollmentPastePayloadSheet: View {
    @Bindable var viewModel: EnrollmentViewModel

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                Text(
                    "Paste the JSON payload printed by boveda identity provision --qr. "
                        + "The payload is discarded from memory immediately after verification and storage."
                )
                .font(BovedaTypography.subheadline)
                .foregroundStyle(BovedaColors.textSecondary)

                TextEditor(text: $viewModel.rawPayloadInput)
                    .font(BovedaTypography.monoCaption)
                    .foregroundStyle(BovedaColors.accentSoft)
                    .scrollContentBackground(.hidden)
                    .autocorrectionDisabled(true)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .padding(BovedaSpacing.medium)
                    .frame(minHeight: 180)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(BovedaColors.groundDeep)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                    )
                    .accessibilityIdentifier("enroll-paste-input")

                Button {
                    let raw = viewModel.rawPayloadInput
                    Task {
                        await viewModel.submitRawPayload(raw)
                    }
                } label: {
                    HStack(spacing: BovedaSpacing.small) {
                        if viewModel.isVerifying {
                            ProgressView()
                                .tint(BovedaColors.accentForeground)
                        }
                        Text("Verify Payload")
                    }
                    .font(BovedaTypography.bodyStrong)
                    .foregroundStyle(BovedaColors.accentForeground)
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(BovedaColors.accent)
                    )
                }
                .buttonStyle(.plain)
                .disabled(
                    viewModel.isVerifying
                        || viewModel.rawPayloadInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
                .accessibilityIdentifier("enroll-paste-submit-button")

                Spacer()
            }
            .padding(BovedaSpacing.screenHorizontal)
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("Paste Enrollment JSON")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        viewModel.closePasteSheet()
                    }
                    .accessibilityIdentifier("enroll-paste-cancel-button")
                }
            }
        }
    }
}

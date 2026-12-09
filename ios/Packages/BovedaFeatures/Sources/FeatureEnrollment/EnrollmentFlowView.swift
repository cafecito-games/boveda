// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import SwiftUI

/// End-to-end enrollment flow guiding the user from welcome to QR/JSON capture and verified Keychain storage.
public struct EnrollmentFlowView: View {
    @State private var viewModel: EnrollmentViewModel
    @State private var isTorchEnabled = false
    private let onEnrolled: (ServerProfile) -> Void

    public init(
        dependencies: BovedaDependencies,
        isReEnrollment: Bool = false,
        reEnrollmentReason: CredentialInvalidationReason? = nil,
        reEnrollmentMessage: String? = nil,
        onEnrolled: @escaping (ServerProfile) -> Void
    ) {
        self._viewModel = State(
            initialValue: EnrollmentViewModel(
                enrollmentService: dependencies.enrollmentService,
                isReEnrollment: isReEnrollment,
                reEnrollmentReason: reEnrollmentReason,
                reEnrollmentMessage: reEnrollmentMessage
            )
        )
        self.onEnrolled = onEnrolled
    }

    public init(
        viewModel: EnrollmentViewModel,
        onEnrolled: @escaping (ServerProfile) -> Void
    ) {
        self._viewModel = State(initialValue: viewModel)
        self.onEnrolled = onEnrolled
    }

    public var body: some View {
        Group {
            switch viewModel.step {
            case .welcome:
                welcomeScreen
            case .scan:
                EnrollmentScannerStepView(
                    viewModel: viewModel,
                    isTorchEnabled: $isTorchEnabled
                )
            case .confirm(let verification):
                EnrollmentConfirmView(
                    viewModel: viewModel,
                    verification: verification,
                    onEnrolled: onEnrolled
                )
            }
        }
        .bovedaScreenBackground()
        .sheet(isPresented: $viewModel.isShowingPasteSheet) {
            EnrollmentPastePayloadSheet(viewModel: viewModel)
        }
    }

    private var welcomeScreen: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(spacing: BovedaSpacing.xLarge) {
                    if viewModel.isReEnrollment {
                        BovedaBanner(
                            tone: .warning,
                            title: viewModel.reEnrollmentBannerTitle,
                            detail: viewModel.reEnrollmentBannerMessage
                        )
                        .accessibilityIdentifier("enroll-reenroll-banner")
                    }

                    Spacer(minLength: BovedaSpacing.xLarge)
                    vaultBadge

                    VStack(spacing: BovedaSpacing.small) {
                        Text("Boveda")
                            .font(BovedaTypography.largeTitle)
                            .foregroundStyle(BovedaColors.textPrimary)

                        Text(
                            viewModel.isReEnrollment
                                ? "Reconnect this device with a freshly provisioned identity."
                                : "No server configured on this device yet."
                        )
                        .font(BovedaTypography.subheadline)
                        .foregroundStyle(BovedaColors.textSecondary)
                        .multilineTextAlignment(.center)
                    }

                    workstationInstructionCard
                    EnrollmentFeedbackBanners(viewModel: viewModel)
                }
                .padding(.horizontal, BovedaSpacing.xxLarge)
                .padding(.top, BovedaSpacing.xxLarge)
                .padding(.bottom, BovedaSpacing.xLarge)
            }

            welcomeActions
                .padding(.horizontal, BovedaSpacing.xxLarge)
                .padding(.bottom, BovedaSpacing.xxLarge)
        }
    }

    private var vaultBadge: some View {
        ZStack {
            RoundedRectangle(cornerRadius: BovedaRadius.sheet, style: .continuous)
                .fill(BovedaColors.accent.opacity(0.13))
                .frame(width: 76, height: 76)
                .overlay(
                    RoundedRectangle(cornerRadius: BovedaRadius.sheet, style: .continuous)
                        .strokeBorder(BovedaColors.accent.opacity(0.30), lineWidth: 1)
                )

            Image(systemName: "lock.fill")
                .font(.system(size: 32, weight: .semibold))
                .foregroundStyle(BovedaColors.accent)
        }
    }

    private var workstationInstructionCard: some View {
        BovedaCard {
            VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                BovedaSectionHeader("On your workstation")

                Text("Create an identity for this device, then scan the code it prints:")
                    .font(BovedaTypography.subheadline)
                    .foregroundStyle(BovedaColors.textPrimary)

                Text("boveda identity provision --qr")
                    .font(BovedaTypography.monoCaption)
                    .foregroundStyle(BovedaColors.accentSoft)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(.horizontal, BovedaSpacing.medium)
                    .padding(.vertical, 10)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                            .fill(BovedaColors.groundDeep)
                    )

                Text("This device gets its own identity, so revoking it later affects nothing else.")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            }
        }
    }

    private var welcomeActions: some View {
        VStack(spacing: BovedaSpacing.small) {
            Button {
                viewModel.openScanner()
            } label: {
                HStack(spacing: BovedaSpacing.small) {
                    Image(systemName: "qrcode.viewfinder")
                    Text("Scan Enrollment QR")
                }
                .font(BovedaTypography.bodyStrong)
                .foregroundStyle(BovedaColors.accentForeground)
                .frame(maxWidth: .infinity, minHeight: 50)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                        .fill(BovedaColors.accent)
                )
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isVerifying)
            .accessibilityIdentifier("enroll-scan-button")

            Button {
                viewModel.openPasteSheet()
            } label: {
                Text("Paste Enrollment JSON")
                    .font(BovedaTypography.subheadlineStrong)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                            .fill(Color.clear)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                            .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                    )
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isVerifying)
            .accessibilityIdentifier("enroll-paste-button")
        }
    }
}

struct EnrollmentFeedbackBanners: View {
    let viewModel: EnrollmentViewModel

    var body: some View {
        if let reason = viewModel.policyDeniedReason {
            PolicyDeniedBanner(reason: reason)
        } else if let errorMessage = viewModel.errorMessage {
            BovedaBanner(
                tone: .danger,
                title: "Enrollment failed",
                detail: errorMessage
            )
            .accessibilityIdentifier("enroll-error-banner")
        }
    }
}

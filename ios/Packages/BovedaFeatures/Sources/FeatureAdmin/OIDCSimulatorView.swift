// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

/// OIDC claim simulation screen validating synthetic claims or a JWT against an identity's trust policy.
public struct OIDCSimulatorView: View {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    @State private var viewModel: PolicyToolsViewModel

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
        self._viewModel = State(
            initialValue: PolicyToolsViewModel(dependencies: dependencies, appContext: appContext)
        )
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                Text("Simulate an OIDC identity's trust policy against synthetic claims without issuing tokens.")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)

                if viewModel.isOffline || appContext.isOffline {
                    OfflineReadOnlyBanner(showsWriteRefusalNote: false)
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(
                        reason: reason,
                        title: "OIDC simulation denied",
                        actionSummary: "POST /v1/admin/oidc/simulate"
                    )
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(tone: .danger, title: "Simulation failed", detail: errorMessage)
                }

                identitySection
                claimsSection
                simulateButton

                if let result = viewModel.oidcResult {
                    resultSection(result)
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("OIDC Simulator")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .task {
            await viewModel.loadOptions()
        }
    }

    private var identitySection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Target identity")
            BovedaCard(padding: BovedaSpacing.medium) {
                VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                    TextField("Identity ID (e.g. ci-github-actions)", text: $viewModel.oidcIdentityID)
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(BovedaColors.textPrimary)
                        .autocorrectionDisabled(true)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif

                    let oidcIdentities = viewModel.availableIdentities.filter { $0.authType == .oidc }
                    if !oidcIdentities.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: BovedaSpacing.xSmall) {
                                ForEach(oidcIdentities) { identity in
                                    Button(identity.id) {
                                        viewModel.oidcIdentityID = identity.id
                                    }
                                    .font(BovedaTypography.monoCaption)
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private var claimsSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Claims") {
                Button("Add claim") {
                    viewModel.addClaimEntry()
                }
                .font(BovedaTypography.caption.weight(.semibold))
                .foregroundStyle(BovedaColors.accent)
            }

            BovedaCard(padding: BovedaSpacing.medium) {
                VStack(spacing: BovedaSpacing.medium) {
                    ForEach($viewModel.claimEntries) { $entry in
                        HStack(spacing: BovedaSpacing.small) {
                            TextField("claim", text: $entry.key)
                                .font(BovedaTypography.monoCaption)
                                .frame(width: 100)
                                .autocorrectionDisabled(true)
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif

                            TextField("value", text: $entry.value)
                                .font(BovedaTypography.monoCaption)
                                .autocorrectionDisabled(true)
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif

                            Button {
                                viewModel.removeClaimEntry(id: entry.id)
                            } label: {
                                Image(systemName: "minus.circle")
                                    .foregroundStyle(BovedaColors.textTertiary)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Remove claim \(entry.key)")
                        }
                    }
                }
            }
        }
    }

    private var simulateButton: some View {
        Button {
            Task { await viewModel.runOIDCSimulation() }
        } label: {
            HStack(spacing: BovedaSpacing.small) {
                if viewModel.isSimulatingOIDC {
                    ProgressView()
                        .tint(BovedaColors.accentForeground)
                }
                Text("Simulate")
            }
            .font(BovedaTypography.bodyStrong)
            .foregroundStyle(BovedaColors.accentForeground)
            .frame(maxWidth: .infinity, minHeight: 46)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .fill(BovedaColors.accent)
            )
        }
        .buttonStyle(.plain)
        .disabled(viewModel.isSimulatingOIDC)
    }

    private func resultSection(_ result: OIDCSimulateResult) -> some View {
        let accentColor = result.allowed ? BovedaColors.success : BovedaColors.danger

        return VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            HStack(spacing: BovedaSpacing.small) {
                Image(systemName: result.allowed ? "checkmark.circle" : "xmark.circle")
                    .foregroundStyle(accentColor)
                Text(result.allowed ? "OIDC trust matched" : "OIDC trust rejected")
                    .font(BovedaTypography.headline)
                    .foregroundStyle(accentColor)
            }
            .padding(BovedaSpacing.medium)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .fill(accentColor.opacity(0.08))
            )
            .overlay(
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .strokeBorder(accentColor.opacity(0.28), lineWidth: 1)
            )

            if !result.checks.isEmpty {
                BovedaSectionHeader("Claim checks")
                VStack(spacing: BovedaSpacing.small) {
                    ForEach(result.checks) { check in
                        OIDCCheckRowCard(check: check)
                    }
                }
            }
        }
    }
}

private struct OIDCCheckRowCard: View {
    let check: OIDCCheckResult

    var body: some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                HStack {
                    Text(check.name)
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(BovedaColors.textPrimary)
                    Spacer()
                    BovedaBadge(
                        check.passed ? "PASS" : "FAIL",
                        tone: check.passed ? .success : .danger,
                        isMonospace: true
                    )
                }

                if let expected = check.expected, !expected.isEmpty {
                    Text("expected: \(expected)")
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textSecondary)
                }

                if let actual = check.actual, !actual.isEmpty {
                    Text("actual: \(actual)")
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textSecondary)
                }

                if let detail = check.detail, !detail.isEmpty {
                    Text(detail)
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            }
        }
    }
}

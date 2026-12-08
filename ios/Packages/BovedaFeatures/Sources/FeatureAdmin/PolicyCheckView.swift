// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

/// Dry-run policy evaluator screen rendering allow/deny verdict, reason string, and rule trace.
public struct PolicyCheckView: View {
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
                Text("Dry run against the real evaluator. Nothing is read or written.")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)

                if viewModel.isOffline || appContext.isOffline {
                    OfflineReadOnlyBanner(showsWriteRefusalNote: false)
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(
                        reason: reason,
                        title: "Policy check unavailable",
                        actionSummary: "POST /v1/admin/policies/check"
                    )
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(tone: .danger, title: "Policy check failed", detail: errorMessage)
                }

                inputFormCard
                evaluateButton

                if let result = viewModel.policyResult {
                    decisionCard(result)
                    traceSection(result.trace)
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Policy Check")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .task {
            await viewModel.loadOptions()
        }
    }

    private var inputFormCard: some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            VStack(spacing: BovedaSpacing.medium) {
                inputFieldRow(label: "Identity", placeholder: "ci-deploy", text: $viewModel.identityID)

                if !viewModel.availableIdentities.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: BovedaSpacing.xSmall) {
                            ForEach(viewModel.availableIdentities) { identity in
                                Button(identity.id) {
                                    viewModel.identityID = identity.id
                                }
                                .font(BovedaTypography.monoCaption)
                                .buttonStyle(.bordered)
                            }
                        }
                    }
                }

                Divider().overlay(BovedaColors.hairline)

                HStack {
                    Text("Action")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textSecondary)
                        .frame(width: 86, alignment: .leading)

                    Picker("Action", selection: $viewModel.action) {
                        ForEach(PolicyToolsViewModel.standardActions, id: \.self) { action in
                            Text(action).tag(action)
                        }
                    }
                    .pickerStyle(.menu)
                    Spacer()
                }

                Divider().overlay(BovedaColors.hairline)
                inputFieldRow(label: "Project", placeholder: "platform", text: $viewModel.project)

                Divider().overlay(BovedaColors.hairline)
                inputFieldRow(label: "Environment", placeholder: "prod", text: $viewModel.environment)

                Divider().overlay(BovedaColors.hairline)
                inputFieldRow(label: "Path", placeholder: "/services/auth", text: $viewModel.pathText)

                Divider().overlay(BovedaColors.hairline)

                HStack {
                    Text("Listener")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textSecondary)
                        .frame(width: 86, alignment: .leading)

                    Picker("Listener", selection: $viewModel.listener) {
                        Text("workload").tag("workload")
                        Text("admin").tag("admin")
                        Text("unspecified").tag("")
                    }
                    .pickerStyle(.menu)
                    Spacer()
                }

                Divider().overlay(BovedaColors.hairline)
                inputFieldRow(label: "Source IP", placeholder: "100.64.0.10 (optional)", text: $viewModel.sourceIP)
            }
        }
    }

    private func inputFieldRow(label: String, placeholder: String, text: Binding<String>) -> some View {
        HStack(spacing: BovedaSpacing.small) {
            Text(label)
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textSecondary)
                .frame(width: 86, alignment: .leading)

            TextField(placeholder, text: text)
                .font(BovedaTypography.monoSubheadline)
                .foregroundStyle(BovedaColors.textPrimary)
                .autocorrectionDisabled(true)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
        }
    }

    private var evaluateButton: some View {
        Button {
            Task { await viewModel.runPolicyCheck() }
        } label: {
            HStack(spacing: BovedaSpacing.small) {
                if viewModel.isCheckingPolicy {
                    ProgressView()
                        .tint(BovedaColors.accentForeground)
                }
                Text("Evaluate")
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
        .disabled(viewModel.isCheckingPolicy)
    }

    private func decisionCard(_ result: PolicyCheckResult) -> some View {
        let accentColor = result.allowed ? BovedaColors.success : BovedaColors.danger

        return VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            HStack(spacing: BovedaSpacing.small) {
                Image(systemName: result.allowed ? "checkmark.circle" : "xmark.circle")
                    .font(.headline.weight(.semibold))
                    .foregroundStyle(accentColor)

                Text(result.allowed ? "ALLOW" : "DENY")
                    .font(BovedaTypography.headline)
                    .foregroundStyle(accentColor)
            }

            Text(result.reason)
                .font(BovedaTypography.monoCaption)
                .foregroundStyle(result.allowed ? BovedaColors.textPrimary : BovedaColors.dangerSoft)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(BovedaSpacing.large)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                .fill(accentColor.opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                .strokeBorder(accentColor.opacity(0.28), lineWidth: 1)
        )
    }

    private func traceSection(_ trace: PolicyEvaluationTrace) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Rule evaluation trace")

            if trace.matchedRule == nil && trace.deniedByRule == nil {
                BovedaCard(padding: BovedaSpacing.medium) {
                    Text("No explicit allow or deny rule matched (default deny).")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            } else {
                if let matched = trace.matchedRule {
                    VStack(alignment: .leading, spacing: BovedaSpacing.xxSmall) {
                        Text("MATCHED ALLOW RULE")
                            .font(BovedaTypography.sectionHeader)
                            .foregroundStyle(BovedaColors.success)
                        PolicyRuleCardView(rule: matched)
                    }
                }
                if let denied = trace.deniedByRule {
                    VStack(alignment: .leading, spacing: BovedaSpacing.xxSmall) {
                        Text("DECISIVE DENY RULE")
                            .font(BovedaTypography.sectionHeader)
                            .foregroundStyle(BovedaColors.danger)
                        PolicyRuleCardView(rule: denied)
                    }
                }
            }
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

/// Directory of Boveda identities with auth-type segmentation and creation flow.
public struct IdentitiesListView: View {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    @State private var viewModel: IdentitiesViewModel
    @State private var isPresentingCreateSheet = false

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
        self._viewModel = State(
            initialValue: IdentitiesViewModel(dependencies: dependencies, appContext: appContext)
        )
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                Picker("Auth Type", selection: $viewModel.authFilter) {
                    ForEach(IdentityAuthFilter.allCases) { filter in
                        Text(filter.label).tag(filter)
                    }
                }
                .pickerStyle(.segmented)

                if viewModel.isOffline || appContext.isOffline {
                    OfflineReadOnlyBanner(
                        onRetry: {
                            Task { await viewModel.loadIdentities() }
                        }
                    )
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(
                        reason: reason,
                        title: "Identities access denied",
                        actionSummary: "GET /v1/admin/identities"
                    )
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(tone: .danger, title: "Unable to load identities", detail: errorMessage)
                }

                contentSection
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Identities")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    isPresentingCreateSheet = true
                } label: {
                    Image(systemName: "plus")
                }
                .disabled(viewModel.isOffline || appContext.isOffline)
                .accessibilityLabel("Create identity")
            }
        }
        .refreshable {
            await viewModel.loadIdentities()
        }
        .task {
            await viewModel.loadIdentities()
        }
        .sheet(isPresented: $isPresentingCreateSheet) {
            CreateIdentitySheet(viewModel: viewModel)
        }
    }

    @ViewBuilder
    private var contentSection: some View {
        if viewModel.isLoading && viewModel.identities.isEmpty {
            BovedaLoadingView("Loading identities…")
        } else if viewModel.filteredIdentities.isEmpty && viewModel.policyDeniedReason == nil {
            BovedaEmptyStateView(
                systemImage: "person.badge.key",
                title: "No identities found",
                message: viewModel.authFilter == .all
                    ? "Create an identity to grant scoped access to workloads or devices."
                    : "No \(viewModel.authFilter.label.lowercased()) identities match this filter.",
                actionTitle: viewModel.authFilter == .all ? "Create identity" : "Show all",
                action: {
                    if viewModel.authFilter == .all {
                        isPresentingCreateSheet = true
                    } else {
                        viewModel.authFilter = .all
                    }
                }
            )
        } else {
            LazyVStack(spacing: BovedaSpacing.small) {
                ForEach(viewModel.filteredIdentities) { identity in
                    NavigationLink {
                        IdentityDetailView(
                            identityID: identity.id,
                            initialIdentity: identity,
                            dependencies: dependencies,
                            appContext: appContext
                        )
                    } label: {
                        IdentityRowCard(identity: identity)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }
}

private struct IdentityRowCard: View {
    let identity: Identity

    private var statusColor: Color {
        if identity.disabled {
            return BovedaColors.textTertiary
        }
        if identity.isAdmin || identity.authType == .admin {
            return BovedaColors.warning
        }
        return BovedaColors.success
    }

    private var authBadgeTone: BovedaBadge.Tone {
        switch identity.authType {
        case .universal:
            return .accent
        case .oidc:
            return .neutral
        case .admin:
            return .warning
        }
    }

    private var detailSummary: String {
        if identity.disabled {
            return "disabled · \(identity.networkScope)"
        }
        if let oidc = identity.oidc {
            let provider = oidc.provider ?? oidc.issuer
            return "\(provider) · \(identity.policies.count) policies"
        }
        let activeSecrets = identity.clientSecrets.filter { $0.revokedAt == nil }.count
        let secretLabel = activeSecrets == 1 ? "1 secret" : "\(activeSecrets) secrets"
        return "\(secretLabel) · \(identity.networkScope)"
    }

    var body: some View {
        HStack(spacing: BovedaSpacing.medium) {
            Circle()
                .fill(statusColor)
                .frame(width: 8, height: 8)

            VStack(alignment: .leading, spacing: 3) {
                Text(identity.id)
                    .font(BovedaTypography.monoSubheadline)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .lineLimit(1)

                Text(detailSummary)
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .lineLimit(1)
            }

            Spacer(minLength: BovedaSpacing.xSmall)

            BovedaBadge(identity.authType.rawValue, tone: authBadgeTone, isMonospace: true)

            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(BovedaColors.textTertiary)
        }
        .padding(.horizontal, BovedaSpacing.medium)
        .padding(.vertical, BovedaSpacing.medium)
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

private struct CreateIdentitySheet: View {
    @Environment(\.dismiss) private var dismiss
    let viewModel: IdentitiesViewModel

    @State private var name = ""
    @State private var identityDescription = ""
    @State private var authType: IdentityAuthType = .universal
    @State private var isAdmin = false
    @State private var networkScope: NetworkScope = .any
    @State private var tokenTTLSeconds = "900"
    @State private var maxTTLSeconds = "7200"
    @State private var oidcIssuer = "https://token.actions.githubusercontent.com"
    @State private var oidcAudience = ""
    @State private var oidcProvider = "github"
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Identity") {
                    TextField("Name (e.g. boveda-ios-ipad)", text: $name)
                        .font(BovedaTypography.monoBody)
                        .autocorrectionDisabled(true)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif

                    TextField("Description (optional)", text: $identityDescription)

                    Picker("Auth type", selection: $authType) {
                        Text("Universal").tag(IdentityAuthType.universal)
                        Text("OIDC").tag(IdentityAuthType.oidc)
                    }

                    Picker("Network scope", selection: $networkScope) {
                        Text("any").tag(NetworkScope.any)
                        Text("private_only").tag(NetworkScope.privateOnly)
                    }

                    Toggle("Admin privileges", isOn: $isAdmin)
                }

                Section("Token Lifetime (Seconds)") {
                    TextField("Token TTL", text: $tokenTTLSeconds)
                        .font(BovedaTypography.monoBody)
                    TextField("Max TTL", text: $maxTTLSeconds)
                        .font(BovedaTypography.monoBody)
                }

                if authType == .oidc {
                    Section("OIDC Trust") {
                        TextField("Provider (e.g. github)", text: $oidcProvider)
                            .font(BovedaTypography.monoBody)
                            .autocorrectionDisabled(true)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                        TextField("Issuer URL", text: $oidcIssuer)
                            .font(BovedaTypography.monoBody)
                            .autocorrectionDisabled(true)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                        TextField("Audience", text: $oidcAudience)
                            .font(BovedaTypography.monoBody)
                            .autocorrectionDisabled(true)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                    }
                }

                if let errorMessage {
                    Section {
                        BovedaBanner(tone: .danger, title: "Unable to create identity", detail: errorMessage)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("New Identity")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        submit()
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || viewModel.isSaving)
                }
            }
        }
    }

    private func submit() {
        let oidcConfig: OIDCTrustConfig?
        if authType == .oidc {
            oidcConfig = OIDCTrustConfig(
                provider: oidcProvider.trimmingCharacters(in: .whitespacesAndNewlines),
                issuer: oidcIssuer.trimmingCharacters(in: .whitespacesAndNewlines),
                audience: oidcAudience.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        } else {
            oidcConfig = nil
        }

        let trimmedDescription = identityDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        let input = CreateIdentityInput(
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            description: trimmedDescription.isEmpty ? nil : trimmedDescription,
            authType: authType,
            isAdmin: isAdmin,
            networkScope: networkScope.rawValue,
            tokenTTLSeconds: Int(tokenTTLSeconds),
            maxTTLSeconds: Int(maxTTLSeconds),
            policies: [],
            oidc: oidcConfig
        )

        errorMessage = nil
        Task {
            do {
                try await viewModel.createIdentity(input)
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }
}

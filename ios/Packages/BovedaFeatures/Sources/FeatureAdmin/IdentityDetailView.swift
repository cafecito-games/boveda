// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

/// Detailed inspection and management view for a single Boveda identity.
public struct IdentityDetailView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    private let identityID: String
    private let initialIdentity: Identity?
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    @State private var viewModel: IdentitiesViewModel
    @State private var isPresentingEditSheet = false
    @State private var isPresentingMintSheet = false
    @State private var isPresentingRevokeTokens = false
    @State private var isPresentingDeleteIdentity = false
    @State private var secretPendingRevoke: ClientSecretMetadata?

    public init(
        identityID: String,
        initialIdentity: Identity? = nil,
        dependencies: BovedaDependencies,
        appContext: AppContext
    ) {
        self.identityID = identityID
        self.initialIdentity = initialIdentity
        self.dependencies = dependencies
        self.appContext = appContext
        self._viewModel = State(
            initialValue: IdentitiesViewModel(dependencies: dependencies, appContext: appContext)
        )
    }

    private var activeIdentity: Identity? {
        viewModel.selectedIdentity ?? initialIdentity
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                if let identity = activeIdentity {
                    headerSection(identity)

                    if let oidc = identity.oidc {
                        oidcTrustSection(oidc)
                    }

                    policiesSection(identity)
                    clientSecretsSection(identity)
                    destructiveActionsSection(identity)
                } else if viewModel.isLoading {
                    BovedaLoadingView("Loading identity…")
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(reason: reason, title: "Identity access denied")
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(tone: .danger, title: "Operation failed", detail: errorMessage)
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle(identityID)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            if activeIdentity != nil {
                ToolbarItem(placement: .primaryAction) {
                    Button("Edit") {
                        isPresentingEditSheet = true
                    }
                    .disabled(viewModel.isOffline || appContext.isOffline)
                }
            }
        }
        .task {
            await viewModel.loadIdentity(id: identityID)
        }
        .onChange(of: scenePhase) { _, newPhase in
            viewModel.handleScenePhaseChange(newPhase)
        }
        .sheet(isPresented: $isPresentingEditSheet) {
            if let identity = activeIdentity {
                EditIdentitySheet(identity: identity, viewModel: viewModel)
            }
        }
        .sheet(isPresented: $isPresentingMintSheet) {
            MintClientSecretFormSheet(identityID: identityID, viewModel: viewModel)
        }
        .sheet(
            item: Binding(
                get: { viewModel.mintedClientSecret },
                set: { updated in
                    if updated == nil {
                        viewModel.clearMintedClientSecret()
                    }
                }
            )
        ) { mintedSecret in
            ClientSecretRevealSheet(
                identityName: activeIdentity?.id ?? identityID,
                mintedSecret: mintedSecret,
                onClear: { viewModel.clearMintedClientSecret() }
            )
        }
        .sheet(item: $secretPendingRevoke) { secret in
            DangerConfirmSheet(
                title: "Revoke client secret",
                targetLabel: "\(secret.prefix)…",
                consequences: [
                    "Any device or workload authenticating with this secret will be rejected immediately.",
                    "Existing bearer tokens remain valid until expiry unless you also revoke live tokens.",
                ],
                confirmButtonTitle: "Revoke with Face ID",
                onConfirm: {
                    try await viewModel.revokeClientSecret(identityID: identityID, secretID: secret.id)
                }
            )
        }
        .sheet(isPresented: $isPresentingRevokeTokens) {
            DangerConfirmSheet(
                title: "Revoke live tokens",
                targetLabel: identityID,
                consequences: [
                    "Every active bearer token issued to \(identityID) is invalidated immediately.",
                    "Workloads holding a valid credential will need to re-authenticate.",
                ],
                confirmButtonTitle: "Revoke with Face ID",
                onConfirm: {
                    try await viewModel.revokeIdentityTokens(id: identityID)
                }
            )
        }
        .sheet(isPresented: $isPresentingDeleteIdentity) {
            DangerConfirmSheet(
                title: "Delete identity",
                targetLabel: identityID,
                consequences: [
                    "All client secrets and policy bindings for \(identityID) are permanently deleted.",
                    "Any live tokens or workloads using this identity lose access immediately.",
                ],
                confirmButtonTitle: "Delete with Face ID",
                onConfirm: {
                    try await viewModel.deleteIdentity(id: identityID)
                    dismiss()
                }
            )
        }
    }
}

private extension IdentityDetailView {
    func headerSection(_ identity: Identity) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            Text(identity.id)
                .font(BovedaTypography.monoTitle)
                .foregroundStyle(BovedaColors.textPrimary)

            if identity.name != identity.id {
                Text(identity.name)
                    .font(BovedaTypography.subheadline)
                    .foregroundStyle(BovedaColors.textSecondary)
            }

            if let description = identity.description, !description.isEmpty {
                Text(description)
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: BovedaSpacing.xSmall) {
                    BovedaBadge(
                        identity.authType.rawValue,
                        tone: identity.authType == .universal ? .accent : .neutral,
                        isMonospace: true
                    )
                    BovedaBadge("network_scope: \(identity.networkScope)", tone: .neutral, isMonospace: true)
                    if identity.tokenTTLSeconds > 0 || identity.maxTTLSeconds > 0 {
                        BovedaBadge(
                            "ttl \(identity.tokenTTLSeconds)s / max \(identity.maxTTLSeconds)s",
                            tone: .neutral,
                            isMonospace: true
                        )
                    }
                    if identity.isAdmin {
                        BovedaBadge("admin", tone: .warning, isMonospace: true)
                    }
                    if identity.disabled {
                        BovedaBadge("disabled", tone: .danger, isMonospace: true)
                    }
                }
            }
        }
    }

    func oidcTrustSection(_ oidc: OIDCTrustConfig) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("OIDC trust")
            BovedaCard(padding: BovedaSpacing.medium) {
                VStack(spacing: 0) {
                    if let provider = oidc.provider, !provider.isEmpty {
                        BovedaKeyValueRow(label: "Provider", value: provider, isMonospace: true, showsDivider: true)
                    }
                    BovedaKeyValueRow(label: "Issuer", value: oidc.issuer, isMonospace: true, showsDivider: true)
                    BovedaKeyValueRow(
                        label: "Audience",
                        value: oidc.audience,
                        isMonospace: true,
                        showsDivider: oidc.subject != nil || !oidc.claims.isEmpty
                    )
                    if let subject = oidc.subject, !subject.isEmpty {
                        BovedaKeyValueRow(
                            label: "Subject",
                            value: subject,
                            isMonospace: true,
                            showsDivider: !oidc.claims.isEmpty
                        )
                    }
                    if !oidc.claims.isEmpty {
                        let summary = oidc.claims
                            .sorted { $0.key < $1.key }
                            .map { "\($0.key): \($0.value.joined(separator: ", "))" }
                            .joined(separator: "\n")
                        BovedaKeyValueRow(label: "Claims", value: summary, isMonospace: true, showsDivider: false)
                    }
                }
            }
        }
    }

    func policiesSection(_ identity: Identity) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Policies")

            if identity.policies.isEmpty {
                BovedaCard(padding: BovedaSpacing.medium) {
                    Text("No policy rules attached (default deny).")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            } else {
                VStack(spacing: BovedaSpacing.small) {
                    ForEach(Array(identity.policies.enumerated()), id: \.offset) { _, rule in
                        PolicyRuleCardView(rule: rule)
                    }
                }
            }
        }
    }

    func clientSecretsSection(_ identity: Identity) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Client secrets") {
                Button("Mint new") {
                    isPresentingMintSheet = true
                }
                .font(BovedaTypography.caption.weight(.semibold))
                .foregroundStyle(BovedaColors.accent)
                .disabled(viewModel.isOffline || appContext.isOffline)
            }

            if identity.clientSecrets.isEmpty {
                BovedaCard(padding: BovedaSpacing.medium) {
                    Text("No client secrets attached to this identity.")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            } else {
                BovedaCard(padding: 0) {
                    VStack(spacing: 0) {
                        ForEach(Array(identity.clientSecrets.enumerated()), id: \.element.id) { index, secret in
                            clientSecretRow(secret, showsDivider: index < identity.clientSecrets.count - 1)
                        }
                    }
                }
            }
        }
    }

    func clientSecretRow(_ secret: ClientSecretMetadata, showsDivider: Bool) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: BovedaSpacing.small) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(secret.prefix)…")
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(
                            secret.revokedAt == nil ? BovedaColors.textPrimary : BovedaColors.textTertiary
                        )

                    Text(clientSecretDetail(secret))
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }

                Spacer()

                if secret.revokedAt != nil {
                    BovedaBadge("REVOKED", tone: .neutral, isMonospace: true)
                } else {
                    BovedaBadge("ACTIVE", tone: .success, isMonospace: true)

                    Button("Revoke") {
                        secretPendingRevoke = secret
                    }
                    .font(BovedaTypography.caption.weight(.semibold))
                    .foregroundStyle(BovedaColors.danger)
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, BovedaSpacing.medium)
            .padding(.vertical, BovedaSpacing.medium)

            if showsDivider {
                Rectangle()
                    .fill(BovedaColors.hairline)
                    .frame(height: 1)
                    .padding(.leading, BovedaSpacing.medium)
            }
        }
    }

    func clientSecretDetail(_ secret: ClientSecretMetadata) -> String {
        if let revokedAt = secret.revokedAt {
            return "revoked \(revokedAt.formatted(date: .abbreviated, time: .omitted))"
        }
        var parts = ["created \(secret.createdAt.formatted(date: .abbreviated, time: .omitted))"]
        if let expiresAt = secret.expiresAt {
            parts.append("expires \(expiresAt.formatted(date: .abbreviated, time: .omitted))")
        }
        return parts.joined(separator: " · ")
    }

    func destructiveActionsSection(_ identity: Identity) -> some View {
        HStack(spacing: BovedaSpacing.small) {
            Button {
                isPresentingRevokeTokens = true
            } label: {
                Text("Revoke live tokens")
                    .font(BovedaTypography.subheadlineStrong)
                    .foregroundStyle(BovedaColors.warning)
                    .frame(maxWidth: .infinity, minHeight: 46)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(BovedaColors.warning.opacity(0.12))
                    )
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isOffline || appContext.isOffline)

            Button {
                isPresentingDeleteIdentity = true
            } label: {
                Text("Delete identity")
                    .font(BovedaTypography.subheadlineStrong)
                    .foregroundStyle(BovedaColors.danger)
                    .frame(maxWidth: .infinity, minHeight: 46)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(BovedaColors.danger.opacity(0.12))
                    )
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isOffline || appContext.isOffline)
        }
    }
}

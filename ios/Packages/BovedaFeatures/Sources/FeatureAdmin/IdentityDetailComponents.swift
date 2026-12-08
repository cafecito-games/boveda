// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import Foundation
import SwiftUI

struct PolicyRuleCardView: View {
    let rule: PolicyRule

    private var accentColor: Color {
        rule.effect == .allow ? BovedaColors.success : BovedaColors.danger
    }

    private var scopeSummary: String {
        let projects = rule.projects.isEmpty ? "*" : rule.projects.joined(separator: ", ")
        let environments = rule.environments.isEmpty ? "*" : rule.environments.joined(separator: ", ")
        let paths = rule.paths.isEmpty ? "/**" : rule.paths.joined(separator: ", ")
        return "\(projects) / \(environments) / \(paths)"
    }

    var body: some View {
        HStack(spacing: 0) {
            Rectangle()
                .fill(accentColor)
                .frame(width: 3)

            VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                HStack(spacing: BovedaSpacing.small) {
                    BovedaBadge(
                        rule.effect.rawValue.uppercased(),
                        tone: rule.effect == .allow ? .success : .danger,
                        isMonospace: true
                    )

                    Text(rule.actions.joined(separator: ", "))
                        .font(BovedaTypography.caption.weight(.medium))
                        .foregroundStyle(BovedaColors.textPrimary)
                }

                Text(scopeSummary)
                    .font(BovedaTypography.monoCaption)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .textSelection(.enabled)
            }
            .padding(BovedaSpacing.medium)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(BovedaColors.surface)
        )
        .clipShape(RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .strokeBorder(BovedaColors.hairline, lineWidth: 1)
        )
    }
}

struct EditIdentitySheet: View {
    @Environment(\.dismiss) private var dismiss
    let identity: Identity
    let viewModel: IdentitiesViewModel

    @State private var name: String
    @State private var identityDescription: String
    @State private var isAdmin: Bool
    @State private var disabled: Bool
    @State private var networkScope: String
    @State private var errorMessage: String?

    init(identity: Identity, viewModel: IdentitiesViewModel) {
        self.identity = identity
        self.viewModel = viewModel
        self._name = State(initialValue: identity.name)
        self._identityDescription = State(initialValue: identity.description ?? "")
        self._isAdmin = State(initialValue: identity.isAdmin)
        self._disabled = State(initialValue: identity.disabled)
        self._networkScope = State(initialValue: identity.networkScope)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Identity") {
                    TextField("Name", text: $name)
                    TextField("Description", text: $identityDescription)

                    Picker("Network scope", selection: $networkScope) {
                        Text("any").tag(NetworkScope.any.rawValue)
                        Text("private_only").tag(NetworkScope.privateOnly.rawValue)
                    }

                    Toggle("Admin privileges", isOn: $isAdmin)
                    Toggle("Disabled", isOn: $disabled)
                }

                if let errorMessage {
                    Section {
                        BovedaBanner(tone: .danger, title: "Update failed", detail: errorMessage)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("Edit Identity")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        Task {
                            do {
                                let trimmedDescription = identityDescription
                                    .trimmingCharacters(in: .whitespacesAndNewlines)
                                try await viewModel.updateIdentity(
                                    id: identity.id,
                                    input: UpdateIdentityInput(
                                        name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                                        description: trimmedDescription.isEmpty ? nil : trimmedDescription,
                                        isAdmin: isAdmin,
                                        disabled: disabled,
                                        networkScope: networkScope
                                    )
                                )
                                dismiss()
                            } catch {
                                errorMessage = error.localizedDescription
                            }
                        }
                    }
                    .disabled(viewModel.isSaving)
                }
            }
        }
    }
}

struct MintClientSecretFormSheet: View {
    @Environment(\.dismiss) private var dismiss
    let identityID: String
    let viewModel: IdentitiesViewModel

    @State private var secretDescription = ""
    @State private var hasExpiry = false
    @State private var expiresAt = Date().addingTimeInterval(30 * 86_400)
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("New Client Secret") {
                    TextField("Description (e.g. Deploy runner)", text: $secretDescription)
                    Toggle("Set expiration date", isOn: $hasExpiry)
                    if hasExpiry {
                        DatePicker("Expires", selection: $expiresAt, in: Date()...)
                    }
                }

                Section {
                    BovedaBanner(
                        tone: .warning,
                        title: "Biometric gate & reveal-once",
                        detail: "Minting requires Face ID. The secret is shown once via QR hand-off and "
                            + "cannot be retrieved again."
                    )
                }

                if let errorMessage {
                    Section {
                        BovedaBanner(tone: .danger, title: "Mint failed", detail: errorMessage)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("Mint Client Secret")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Mint with Face ID") {
                        Task {
                            do {
                                try await viewModel.mintClientSecret(
                                    identityID: identityID,
                                    description: secretDescription,
                                    expiresAt: hasExpiry ? expiresAt : nil
                                )
                                dismiss()
                            } catch {
                                errorMessage = error.localizedDescription
                            }
                        }
                    }
                    .disabled(viewModel.isSaving)
                }
            }
        }
    }
}

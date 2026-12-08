// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import SwiftUI

/// Modal editor for creating or updating a secret with in-memory-only draft state,
/// optimistic concurrency (`expected_version`), offline write refusal, and explicit 409 conflict handling.
public struct SecretEditorView: View {
    @Environment(\.dismiss) private var dismiss

    @State private var viewModel: SecretEditorViewModel
    private let onSaved: (SecretMetadata) -> Void

    public init(
        mode: SecretEditorMode,
        project: String,
        environment: String,
        dependencies: BovedaDependencies,
        appContext: AppContext,
        initialValueText: String = "",
        initialEncoding: SecretEncoding = .utf8,
        onSaved: @escaping (SecretMetadata) -> Void
    ) {
        self._viewModel = State(
            initialValue: SecretEditorViewModel(
                mode: mode,
                project: project,
                environment: environment,
                dependencies: dependencies,
                appContext: appContext,
                initialValueText: initialValueText,
                initialEncoding: initialEncoding
            )
        )
        self.onSaved = onSaved
    }

    public init(
        viewModel: SecretEditorViewModel,
        onSaved: @escaping (SecretMetadata) -> Void
    ) {
        self._viewModel = State(initialValue: viewModel)
        self.onSaved = onSaved
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                    if viewModel.isOffline {
                        OfflineReadOnlyBanner(showsWriteRefusalNote: true)
                    }

                    if let reason = viewModel.policyDeniedReason {
                        PolicyDeniedBanner(reason: reason)
                    } else if let errorMessage = viewModel.errorMessage {
                        BovedaBanner(
                            tone: .danger,
                            title: "Save failed",
                            detail: errorMessage
                        )
                    }

                    SecretEditorFieldsSection(viewModel: viewModel)
                }
                .padding(.horizontal, BovedaSpacing.screenHorizontal)
                .padding(.vertical, BovedaSpacing.large)
            }
            .bovedaScreenBackground()
            .navigationTitle(viewModel.isEditing ? "Edit secret" : "New secret")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        viewModel.discardPendingEdit()
                        dismiss()
                    }
                    .foregroundStyle(BovedaColors.textSecondary)
                    .accessibilityIdentifier("secret-editor-cancel-button")
                }

                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        Task {
                            if let saved = await viewModel.save() {
                                onSaved(saved)
                                dismiss()
                            }
                        }
                    } label: {
                        if viewModel.isSaving {
                            ProgressView()
                                .tint(BovedaColors.accent)
                        } else {
                            Text("Save")
                                .font(BovedaTypography.bodyStrong)
                        }
                    }
                    .disabled(!viewModel.canSave)
                    .accessibilityIdentifier("secret-editor-save-button")
                }
            }
            .sheet(
                isPresented: Binding(
                    get: { viewModel.conflictState != nil },
                    set: { isPresented in
                        if !isPresented {
                            viewModel.reviewAndReloadServerVersion()
                        }
                    }
                )
            ) {
                if let conflict = viewModel.conflictState {
                    WriteConflictSheet(
                        secretName: viewModel.trimmedName,
                        conflict: conflict,
                        pendingUTF8Preview: viewModel.encoding == .utf8 ? viewModel.valueText : nil,
                        onReviewAndReload: {
                            viewModel.reviewAndReloadServerVersion()
                        },
                        onDiscardPendingEdit: {
                            viewModel.discardPendingEdit()
                            dismiss()
                        }
                    )
                }
            }
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import Foundation
import SwiftUI

struct EditProjectSheet: View {
    @Environment(\.dismiss) private var dismiss
    let project: Project
    let viewModel: ProjectsViewModel

    @State private var displayName: String
    @State private var projectDescription: String
    @State private var errorMessage: String?

    init(project: Project, viewModel: ProjectsViewModel) {
        self.project = project
        self.viewModel = viewModel
        self._displayName = State(initialValue: project.displayName ?? "")
        self._projectDescription = State(initialValue: project.description ?? "")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Metadata") {
                    TextField("Display name", text: $displayName)
                    TextField("Description", text: $projectDescription)
                }

                if let errorMessage {
                    Section {
                        BovedaBanner(tone: .danger, title: "Update failed", detail: errorMessage)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("Edit \(project.slug)")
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
                                try await viewModel.updateProject(
                                    slug: project.slug,
                                    displayName: displayName,
                                    description: projectDescription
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

struct CreateEnvironmentSheet: View {
    @Environment(\.dismiss) private var dismiss
    let projectSlug: String
    let viewModel: ProjectsViewModel

    @State private var slug = ""
    @State private var environmentDescription = ""
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Environment") {
                    TextField("Slug (e.g. staging)", text: $slug)
                        .font(BovedaTypography.monoBody)
                        .autocorrectionDisabled(true)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif

                    TextField("Description (optional)", text: $environmentDescription)
                }

                if let errorMessage {
                    Section {
                        BovedaBanner(tone: .danger, title: "Unable to create environment", detail: errorMessage)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("New Environment")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        Task {
                            do {
                                try await viewModel.createEnvironment(
                                    projectSlug: projectSlug,
                                    environmentSlug: slug,
                                    description: environmentDescription
                                )
                                dismiss()
                            } catch {
                                errorMessage = error.localizedDescription
                            }
                        }
                    }
                    .disabled(slug.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || viewModel.isSaving)
                }
            }
        }
    }
}

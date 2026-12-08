// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

/// Detailed view for a single project with metadata editing, environment management, and gated deletion.
public struct ProjectDetailView: View {
    @Environment(\.dismiss) private var dismiss

    private let projectSlug: String
    private let initialProject: Project?
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    @State private var viewModel: ProjectsViewModel
    @State private var isPresentingEditSheet = false
    @State private var isPresentingAddEnvironment = false
    @State private var isPresentingDeleteProject = false
    @State private var environmentPendingDelete: ProjectEnvironment?

    public init(
        projectSlug: String,
        initialProject: Project? = nil,
        dependencies: BovedaDependencies,
        appContext: AppContext
    ) {
        self.projectSlug = projectSlug
        self.initialProject = initialProject
        self.dependencies = dependencies
        self.appContext = appContext
        self._viewModel = State(
            initialValue: ProjectsViewModel(dependencies: dependencies, appContext: appContext)
        )
    }

    private var activeProject: Project? {
        viewModel.selectedProject ?? initialProject
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                if let project = activeProject {
                    headerSection(project)
                    metadataSection(project)
                    environmentsSection(project)
                    dangerZoneSection(project)
                } else if viewModel.isLoading {
                    BovedaLoadingView("Loading project…")
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(reason: reason, title: "Project access denied")
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(tone: .danger, title: "Error", detail: errorMessage)
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle(projectSlug)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            if activeProject != nil {
                ToolbarItem(placement: .primaryAction) {
                    Button("Edit") {
                        isPresentingEditSheet = true
                    }
                    .disabled(viewModel.isOffline || appContext.isOffline)
                }
            }
        }
        .task {
            await viewModel.loadProject(slug: projectSlug)
        }
        .sheet(isPresented: $isPresentingEditSheet) {
            if let project = activeProject {
                EditProjectSheet(project: project, viewModel: viewModel)
            }
        }
        .sheet(isPresented: $isPresentingAddEnvironment) {
            CreateEnvironmentSheet(projectSlug: projectSlug, viewModel: viewModel)
        }
        .sheet(isPresented: $isPresentingDeleteProject) {
            if let project = activeProject {
                DangerConfirmSheet(
                    title: "Delete project",
                    targetLabel: project.slug,
                    consequences: [
                        "All \(project.environments.count) environments, secrets, and version history are destroyed.",
                        "This project's Data Encryption Key is permanently removed.",
                        "This cannot be undone from the app. Restore is CLI only.",
                    ],
                    requiredConfirmationText: project.slug,
                    confirmButtonTitle: "Delete with Face ID",
                    onConfirm: {
                        try await viewModel.deleteProject(
                            slug: project.slug,
                            typedConfirmation: project.slug
                        )
                        dismiss()
                    }
                )
            }
        }
        .sheet(item: $environmentPendingDelete) { environment in
            DangerConfirmSheet(
                title: "Delete environment",
                targetLabel: "\(projectSlug) / \(environment.slug)",
                consequences: [
                    "All secrets, folders, and version history in \(environment.slug) are destroyed.",
                    "Policies referencing this environment will stop matching.",
                    "This cannot be undone from the app. Restore is CLI only.",
                ],
                requiredConfirmationText: environment.slug,
                confirmButtonTitle: "Delete with Face ID",
                onConfirm: {
                    try await viewModel.deleteEnvironment(
                        projectSlug: projectSlug,
                        environmentSlug: environment.slug,
                        typedConfirmation: environment.slug
                    )
                }
            )
        }
    }
}

private extension ProjectDetailView {
    func headerSection(_ project: Project) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.xxSmall) {
            Text(project.slug)
                .font(BovedaTypography.monoTitle)
                .foregroundStyle(BovedaColors.textPrimary)

            if let displayName = project.displayName, !displayName.isEmpty {
                Text(displayName)
                    .font(BovedaTypography.subheadline)
                    .foregroundStyle(BovedaColors.textSecondary)
            }

            if let description = project.description, !description.isEmpty {
                Text(description)
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            }
        }
    }

    func metadataSection(_ project: Project) -> some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            VStack(spacing: 0) {
                BovedaKeyValueRow(
                    label: "Environments",
                    value: "\(project.environments.count)",
                    isMonospace: true,
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Created",
                    value: project.createdAt.formatted(date: .abbreviated, time: .shortened),
                    showsDivider: true
                )
                BovedaKeyValueRow(
                    label: "Updated",
                    value: project.updatedAt.formatted(date: .abbreviated, time: .shortened),
                    showsDivider: false
                )
            }
        }
    }

    func environmentsSection(_ project: Project) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Environments") {
                Button("Add") {
                    isPresentingAddEnvironment = true
                }
                .font(BovedaTypography.caption.weight(.semibold))
                .foregroundStyle(BovedaColors.accent)
                .disabled(viewModel.isOffline || appContext.isOffline)
            }

            if project.environments.isEmpty {
                BovedaCard(padding: BovedaSpacing.medium) {
                    Text("No environments configured in this project.")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            } else {
                BovedaCard(padding: 0) {
                    VStack(spacing: 0) {
                        ForEach(Array(project.environments.enumerated()), id: \.element.id) { index, env in
                            environmentRow(env, showsDivider: index < project.environments.count - 1)
                        }
                    }
                }
            }
        }
    }

    func environmentRow(_ env: ProjectEnvironment, showsDivider: Bool) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: BovedaSpacing.medium) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(env.slug)
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(BovedaColors.textPrimary)

                    Text(environmentSubtitle(env))
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }

                Spacer()

                Button {
                    environmentPendingDelete = env
                } label: {
                    Image(systemName: "trash")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(BovedaColors.danger)
                        .frame(width: 32, height: 32)
                        .background(
                            RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                                .fill(BovedaColors.danger.opacity(0.12))
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Delete environment \(env.slug)")
            }
            .padding(.horizontal, BovedaSpacing.medium)
            .frame(minHeight: 54)

            if showsDivider {
                Rectangle()
                    .fill(BovedaColors.hairline)
                    .frame(height: 1)
                    .padding(.leading, BovedaSpacing.medium)
            }
        }
    }

    func environmentSubtitle(_ environment: ProjectEnvironment) -> String {
        let folderCount = environment.folders.count
        let folderText = folderCount == 1 ? "1 folder" : "\(folderCount) folders"
        if let description = environment.description, !description.isEmpty {
            return "\(description) · \(folderText)"
        }
        return folderText
    }

    func dangerZoneSection(_ project: Project) -> some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            Text("DANGER ZONE")
                .font(BovedaTypography.sectionHeader)
                .tracking(0.8)
                .foregroundStyle(BovedaColors.danger)
                .padding(.horizontal, 2)

            Button {
                isPresentingDeleteProject = true
            } label: {
                HStack(spacing: BovedaSpacing.medium) {
                    Image(systemName: "trash")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(BovedaColors.danger)

                    VStack(alignment: .leading, spacing: 2) {
                        Text("Delete project")
                            .font(BovedaTypography.subheadlineStrong)
                            .foregroundStyle(BovedaColors.danger)
                        Text("Face ID, then type \(project.slug)")
                            .font(BovedaTypography.caption)
                            .foregroundStyle(BovedaColors.textSecondary)
                    }

                    Spacer()
                }
                .padding(BovedaSpacing.medium)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                        .fill(BovedaColors.danger.opacity(0.08))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: BovedaRadius.large, style: .continuous)
                        .strokeBorder(BovedaColors.danger.opacity(0.26), lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

/// Lists Boveda projects and their environments, with creation and drill-down management.
public struct ProjectsListView: View {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    @State private var viewModel: ProjectsViewModel
    @State private var isPresentingCreateSheet = false

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
        self._viewModel = State(
            initialValue: ProjectsViewModel(dependencies: dependencies, appContext: appContext)
        )
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                Text("Each project has its own Data Encryption Key.")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)

                if viewModel.isOffline || appContext.isOffline {
                    OfflineReadOnlyBanner(
                        onRetry: {
                            Task { await viewModel.loadProjects() }
                        }
                    )
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(
                        reason: reason,
                        title: "Projects access denied",
                        actionSummary: "GET /v1/admin/projects"
                    )
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(tone: .danger, title: "Project operation failed", detail: errorMessage)
                }

                contentSection
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Projects")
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
                .accessibilityLabel("Create project")
            }
        }
        .refreshable {
            await viewModel.loadProjects()
        }
        .task {
            await viewModel.loadProjects()
        }
        .sheet(isPresented: $isPresentingCreateSheet) {
            CreateProjectSheet(viewModel: viewModel)
        }
    }

    @ViewBuilder
    private var contentSection: some View {
        if viewModel.isLoading && viewModel.projects.isEmpty {
            BovedaLoadingView("Loading projects…")
        } else if viewModel.projects.isEmpty && viewModel.policyDeniedReason == nil {
            BovedaEmptyStateView(
                systemImage: "folder.badge.gearshape",
                title: "No projects yet",
                message: "Create a project to isolate environments under a dedicated Data Encryption Key.",
                actionTitle: "Create project",
                action: { isPresentingCreateSheet = true }
            )
        } else {
            LazyVStack(spacing: BovedaSpacing.small) {
                ForEach(viewModel.projects) { project in
                    NavigationLink {
                        ProjectDetailView(
                            projectSlug: project.slug,
                            initialProject: project,
                            dependencies: dependencies,
                            appContext: appContext
                        )
                    } label: {
                        ProjectRowCard(project: project)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }
}

private struct ProjectRowCard: View {
    let project: Project

    private var monogram: String {
        let parts = project.slug.split(separator: "-")
        if parts.count >= 2,
           let first = parts[0].first,
           let second = parts[1].first {
            return String([first, second]).uppercased()
        }
        return String(project.slug.prefix(2)).uppercased()
    }

    var body: some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                HStack(spacing: BovedaSpacing.medium) {
                    Text(monogram)
                        .font(BovedaTypography.monoBadge)
                        .foregroundStyle(BovedaColors.accent)
                        .frame(width: 32, height: 32)
                        .background(
                            RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                                .fill(BovedaColors.accent.opacity(0.15))
                        )

                    VStack(alignment: .leading, spacing: 2) {
                        Text(project.slug)
                            .font(BovedaTypography.monoBody)
                            .foregroundStyle(BovedaColors.textPrimary)

                        if let subtitle = project.displayName ?? project.description, !subtitle.isEmpty {
                            Text(subtitle)
                                .font(BovedaTypography.caption)
                                .foregroundStyle(BovedaColors.textTertiary)
                                .lineLimit(1)
                        }
                    }

                    Spacer(minLength: BovedaSpacing.small)

                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(BovedaColors.textTertiary)
                }

                if !project.environments.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: BovedaSpacing.xSmall) {
                            ForEach(project.environments) { environment in
                                Text(environment.slug)
                                    .font(BovedaTypography.monoBadge)
                                    .foregroundStyle(BovedaColors.textSecondary)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(
                                        RoundedRectangle(cornerRadius: BovedaRadius.xSmall, style: .continuous)
                                            .fill(BovedaColors.surfaceElevated)
                                    )
                            }
                        }
                    }
                }
            }
        }
    }
}

private struct CreateProjectSheet: View {
    @Environment(\.dismiss) private var dismiss
    let viewModel: ProjectsViewModel

    @State private var slug = ""
    @State private var displayName = ""
    @State private var projectDescription = ""
    @State private var environmentsText = "dev, staging, prod"
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Project") {
                    TextField("Slug (e.g. boveda-prod)", text: $slug)
                        .font(BovedaTypography.monoBody)
                        .autocorrectionDisabled(true)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif

                    TextField("Display name (optional)", text: $displayName)
                    TextField("Description (optional)", text: $projectDescription)
                }

                Section("Initial Environments") {
                    TextField("Comma-separated slugs", text: $environmentsText)
                        .font(BovedaTypography.monoBody)
                        .autocorrectionDisabled(true)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                }

                if let errorMessage {
                    Section {
                        BovedaBanner(tone: .danger, title: "Unable to create project", detail: errorMessage)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("New Project")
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
                    .disabled(slug.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || viewModel.isSaving)
                }
            }
        }
    }

    private func submit() {
        let envs = environmentsText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        errorMessage = nil

        Task {
            do {
                try await viewModel.createProject(
                    slug: slug,
                    displayName: displayName,
                    description: projectDescription,
                    environments: envs
                )
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }
}

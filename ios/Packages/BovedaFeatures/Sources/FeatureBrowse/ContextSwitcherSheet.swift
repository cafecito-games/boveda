// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import SwiftUI

/// Modal sheet for switching the global active project and environment stored in `AppContext`.
public struct ContextSwitcherSheet: View {
    @Environment(\.dismiss) private var dismiss

    @Bindable private var appContext: AppContext
    private let projectsRepository: any ProjectsRepository
    private let onSelectionChanged: ((String, String?) -> Void)?

    public init(
        appContext: AppContext,
        projectsRepository: any ProjectsRepository,
        onSelectionChanged: ((String, String?) -> Void)? = nil
    ) {
        self.appContext = appContext
        self.projectsRepository = projectsRepository
        self.onSelectionChanged = onSelectionChanged
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: BovedaSpacing.xLarge) {
                    if appContext.isLoadingProjects {
                        BovedaLoadingView("Loading projects…")
                    } else if appContext.projects.isEmpty {
                        BovedaEmptyStateView(
                            systemImage: "folder.badge.questionmark",
                            title: "No projects available",
                            message: "Reload to fetch projects for your identity.",
                            actionTitle: "Reload Projects"
                        ) {
                            Task {
                                await appContext.loadProjects(using: projectsRepository)
                            }
                        }
                    } else {
                        projectsSection
                        environmentsSection
                    }
                }
                .padding(.horizontal, BovedaSpacing.screenHorizontal)
                .padding(.vertical, BovedaSpacing.large)
            }
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("Switch context")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        dismiss()
                    }
                    .font(BovedaTypography.bodyStrong)
                    .foregroundStyle(BovedaColors.accent)
                    .accessibilityIdentifier("context-switcher-done-button")
                }
            }
        }
    }

    private var projectsSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Project")

            VStack(spacing: BovedaSpacing.xSmall) {
                ForEach(appContext.projects) { project in
                    projectRow(project)
                }
            }
        }
    }

    private func projectRow(_ project: Project) -> some View {
        let isSelected = appContext.selectedProject?.slug == project.slug

        return Button {
            let nextEnvironment = project.environments.first(where: {
                $0.slug == appContext.resolvedEnvironmentSlug
            })?.slug ?? project.environments.first?.slug
            appContext.select(projectSlug: project.slug, environmentSlug: nextEnvironment)
            onSelectionChanged?(project.slug, nextEnvironment)
        } label: {
            projectRowLabel(project: project, isSelected: isSelected)
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("context-project-\(project.slug)")
    }

    private func projectRowLabel(project: Project, isSelected: Bool) -> some View {
        let envCount = project.environments.count
        let envLabel = envCount == 1 ? "1 environment" : "\(envCount) environments"

        return HStack(spacing: BovedaSpacing.medium) {
            Text(projectMonogram(for: project))
                .font(BovedaTypography.monoBadge)
                .foregroundStyle(BovedaColors.accent)
                .frame(width: 30, height: 30)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                        .fill(BovedaColors.accent.opacity(0.15))
                )

            VStack(alignment: .leading, spacing: 2) {
                Text(project.displayName ?? project.slug)
                    .font(BovedaTypography.bodyStrong)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .lineLimit(1)

                Text("\(project.slug) · \(envLabel)")
                    .font(BovedaTypography.monoCaption)
                    .foregroundStyle(BovedaColors.textTertiary)
                    .lineLimit(1)
            }

            Spacer()

            if isSelected {
                Image(systemName: "checkmark")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundStyle(BovedaColors.accent)
            }
        }
        .padding(.horizontal, BovedaSpacing.medium)
        .frame(minHeight: 54)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(isSelected ? BovedaColors.accent.opacity(0.12) : BovedaColors.surfaceSubtle)
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .strokeBorder(
                    isSelected ? BovedaColors.accent.opacity(0.36) : BovedaColors.hairline,
                    lineWidth: 1
                )
        )
    }

    @ViewBuilder
    private var environmentsSection: some View {
        if let project = appContext.selectedProject {
            VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                BovedaSectionHeader("Environment · \(project.slug)")

                if project.environments.isEmpty {
                    BovedaCard(padding: BovedaSpacing.medium) {
                        Text("This project does not have any environments yet.")
                            .font(BovedaTypography.caption)
                            .foregroundStyle(BovedaColors.textSecondary)
                    }
                } else {
                    LazyVGrid(
                        columns: [GridItem(.adaptive(minimum: 110), spacing: BovedaSpacing.small)],
                        alignment: .leading,
                        spacing: BovedaSpacing.small
                    ) {
                        ForEach(project.environments) { environment in
                            environmentChip(project: project, environment: environment)
                        }
                    }
                }
            }
        }
    }

    private func environmentChip(project: Project, environment: ProjectEnvironment) -> some View {
        let isSelected = appContext.selectedEnvironment?.slug == environment.slug

        return Button {
            appContext.select(projectSlug: project.slug, environmentSlug: environment.slug)
            onSelectionChanged?(project.slug, environment.slug)
        } label: {
            Text(environment.slug)
                .font(BovedaTypography.monoSubheadline)
                .foregroundStyle(isSelected ? BovedaColors.accent : BovedaColors.textPrimary)
                .frame(maxWidth: .infinity, minHeight: 40)
                .padding(.horizontal, BovedaSpacing.medium)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(isSelected ? BovedaColors.accent.opacity(0.14) : Color.clear)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .strokeBorder(
                            isSelected ? BovedaColors.accent.opacity(0.42) : BovedaColors.hairlineStrong,
                            lineWidth: 1
                        )
                )
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("context-env-\(environment.slug)")
    }

    private func projectMonogram(for project: Project) -> String {
        let parts = project.slug.split(whereSeparator: { $0 == "-" || $0 == "_" })
        if parts.count >= 2, let first = parts[0].first, let second = parts[1].first {
            return String([first, second]).uppercased()
        }
        return String(project.slug.prefix(2)).uppercased()
    }
}

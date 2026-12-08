// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureActivity
import FeatureAdmin
import FeatureBrowse
import FeatureSettings
import FeatureShared
import SwiftUI

/// Regular-width iPad 3-column `NavigationSplitView` layout:
/// sidebar (projects & environments tree + section picker) -> content column -> secret detail column.
///
/// Header context chips collapse away in `BrowseView` because the sidebar owns the active project
/// and environment selection.
struct IPadRootView: View {
    let container: AppContainer

    @State private var selectedSection: AppSection = .browse
    @State private var selectedSecret: SecretMetadata?
    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @State private var collapsedProjectSlugs: Set<String> = []
    @State private var browseRefreshToken = UUID()

    private var appContext: AppContext {
        container.appContext
    }

    private var dependencies: BovedaDependencies {
        container.dependencies
    }

    var body: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            sidebarColumn
                .navigationSplitViewColumnWidth(min: 240, ideal: 272, max: 320)
        } content: {
            contentColumn
                .navigationSplitViewColumnWidth(min: 320, ideal: 368, max: 460)
        } detail: {
            detailColumn
        }
        .navigationSplitViewStyle(.balanced)
        .tint(BovedaColors.accent)
        .task {
            if appContext.projects.isEmpty {
                await appContext.loadProjects(using: dependencies.projects)
            }
        }
        .onChange(of: appContext.resolvedProjectSlug) { _, _ in
            selectedSecret = nil
        }
        .onChange(of: appContext.resolvedEnvironmentSlug) { _, _ in
            selectedSecret = nil
        }
    }

    private var contentColumn: some View {
        NavigationStack {
            switch selectedSection {
            case .browse:
                BrowseView(
                    dependencies: dependencies,
                    appContext: appContext,
                    showsContextChips: false,
                    onSelectSecret: { secret in
                        selectedSecret = secret
                    }
                )
                .id(browseRefreshToken)
            case .activity:
                ActivityView(
                    dependencies: dependencies,
                    appContext: appContext
                )
            case .admin:
                AdminHomeView(
                    dependencies: dependencies,
                    appContext: appContext
                )
            case .settings:
                SettingsHomeView(
                    dependencies: dependencies,
                    appContext: appContext,
                    onAddServer: {
                        container.isShowingAddServerSheet = true
                    }
                )
            }
        }
    }

    private var detailColumn: some View {
        NavigationStack {
            if selectedSection == .browse, let secret = selectedSecret {
                SecretDetailView(
                    metadata: secret,
                    dependencies: dependencies,
                    appContext: appContext,
                    onSecretChanged: {
                        browseRefreshToken = UUID()
                    },
                    onSecretDeleted: {
                        selectedSecret = nil
                        browseRefreshToken = UUID()
                    }
                )
                .id(secret.id)
            } else {
                emptyDetailView
            }
        }
    }
}

// MARK: - Sidebar & Empty Detail

private extension IPadRootView {
    var sidebarColumn: some View {
        VStack(spacing: 0) {
            sidebarHeader

            ScrollView {
                VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                    projectsTreeSection
                }
                .padding(.horizontal, BovedaSpacing.medium)
                .padding(.bottom, BovedaSpacing.large)
            }

            Divider()
                .overlay(BovedaColors.hairline)

            sidebarSectionPicker
                .padding(BovedaSpacing.medium)
        }
        .bovedaScreenBackground(color: BovedaColors.groundDeep)
        .toolbar(.hidden, for: .navigationBar)
    }

    var sidebarHeader: some View {
        HStack(spacing: BovedaSpacing.small) {
            Image(systemName: "lock.fill")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(BovedaColors.accent)

            Text("Boveda")
                .font(BovedaTypography.headline)
                .foregroundStyle(BovedaColors.textPrimary)

            Spacer()

            Circle()
                .fill(appContext.isOffline ? BovedaColors.warning : BovedaColors.success)
                .frame(width: 8, height: 8)
                .accessibilityLabel(appContext.isOffline ? "Offline" : "Online")
        }
        .padding(.horizontal, BovedaSpacing.large)
        .padding(.vertical, BovedaSpacing.large)
    }

    var projectsTreeSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            BovedaSectionHeader("Projects & Environments") {
                if appContext.isLoadingProjects {
                    ProgressView()
                        .controlSize(.small)
                }
            }
            .padding(.horizontal, BovedaSpacing.xSmall)

            if appContext.projects.isEmpty {
                Text(appContext.isLoadingProjects ? "Loading projects…" : "No projects available.")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
                    .padding(.horizontal, BovedaSpacing.xSmall)
            } else {
                ForEach(appContext.projects) { project in
                    projectTreeBranch(project)
                }
            }
        }
    }

    func projectTreeBranch(_ project: Project) -> some View {
        let isExpanded = !collapsedProjectSlugs.contains(project.slug)
        return VStack(alignment: .leading, spacing: BovedaSpacing.xxSmall) {
            Button {
                if isExpanded {
                    collapsedProjectSlugs.insert(project.slug)
                } else {
                    collapsedProjectSlugs.remove(project.slug)
                }
            } label: {
                HStack(spacing: BovedaSpacing.small) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(BovedaColors.textTertiary)
                        .frame(width: 12)

                    Text(project.slug)
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(BovedaColors.textPrimary)
                        .lineLimit(1)

                    Spacer()
                }
                .padding(.horizontal, BovedaSpacing.xSmall)
                .padding(.vertical, 6)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("ipad-sidebar-project-\(project.slug)")

            if isExpanded {
                ForEach(project.environments) { environment in
                    environmentTreeRow(project: project, environment: environment)
                }
            }
        }
    }

    func environmentTreeRow(project: Project, environment: ProjectEnvironment) -> some View {
        let isSelected = selectedSection == .browse
            && appContext.resolvedProjectSlug == project.slug
            && appContext.resolvedEnvironmentSlug == environment.slug

        return Button {
            appContext.select(projectSlug: project.slug, environmentSlug: environment.slug)
            selectedSection = .browse
            selectedSecret = nil
        } label: {
            HStack(spacing: BovedaSpacing.small) {
                Circle()
                    .fill(isSelected ? BovedaColors.accent : BovedaColors.textTertiary)
                    .frame(width: 6, height: 6)

                Text(environment.slug)
                    .font(BovedaTypography.subheadlineStrong)
                    .foregroundStyle(isSelected ? BovedaColors.accent : BovedaColors.textSecondary)
                    .lineLimit(1)

                Spacer()

                if !environment.folders.isEmpty {
                    Text("\(environment.folders.count)")
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            }
            .padding(.horizontal, BovedaSpacing.medium)
            .frame(minHeight: 36)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                    .fill(isSelected ? BovedaColors.accent.opacity(0.14) : Color.clear)
            )
            .padding(.leading, BovedaSpacing.large)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("ipad-sidebar-env-\(project.slug)-\(environment.slug)")
    }

    var sidebarSectionPicker: some View {
        VStack(spacing: BovedaSpacing.xxSmall) {
            ForEach(AppSection.allCases) { section in
                let isSelected = selectedSection == section
                Button {
                    selectedSection = section
                    if section != .browse {
                        selectedSecret = nil
                    }
                } label: {
                    HStack(spacing: BovedaSpacing.medium) {
                        Image(systemName: section.systemImage)
                            .font(.system(size: 15, weight: .medium))
                            .foregroundStyle(isSelected ? BovedaColors.accent : BovedaColors.textSecondary)
                            .frame(width: 20)

                        Text(section.title)
                            .font(BovedaTypography.subheadlineStrong)
                            .foregroundStyle(isSelected ? BovedaColors.accent : BovedaColors.textSecondary)

                        Spacer()
                    }
                    .padding(.horizontal, BovedaSpacing.medium)
                    .frame(minHeight: 38)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                            .fill(isSelected ? BovedaColors.accent.opacity(0.14) : Color.clear)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("ipad-sidebar-section-\(section.rawValue)")
            }
        }
    }

    var emptyDetailView: some View {
        BovedaEmptyStateView(
            systemImage: selectedSection == .browse ? "lock.rectangle.stack" : selectedSection.systemImage,
            title: emptyDetailTitle,
            message: emptyDetailMessage
        )
        .bovedaScreenBackground()
        .accessibilityIdentifier("ipad-detail-empty-state")
    }

    var emptyDetailTitle: String {
        switch selectedSection {
        case .browse:
            "Select a secret"
        case .activity:
            "Audit Activity"
        case .admin:
            "Vault Administration"
        case .settings:
            "Device & Server Settings"
        }
    }

    var emptyDetailMessage: String {
        switch selectedSection {
        case .browse:
            "Choose a secret from the list to inspect metadata, review version history, "
                + "or reveal its value with Face ID."
        case .activity:
            "Inspect sanitized audit events from the middle column."
        case .admin:
            "Manage projects, environments, identities, policy checks, and backup exports "
                + "from the middle column."
        case .settings:
            "Review server health, identity policies, diagnostics, and enrolled profiles "
                + "from the middle column."
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import SwiftUI

/// Primary Browse screen supporting global context switching, breadcrumb folder navigation,
/// inline metadata-only scoped search, offline read-only browsing, policy denial banners,
/// and biometric-gated folder/secret mutations.
public struct BrowseView: View {
    @State private var viewModel: BrowseViewModel
    @State private var isShowingContextSwitcher = false
    @State private var isShowingCreateFolderSheet = false
    @State private var isShowingCreateSecretSheet = false
    @State private var newFolderName = ""
    @State private var folderPendingDelete: Folder?
    @State private var secretPendingDelete: SecretMetadata?

    private let dependencies: BovedaDependencies
    private let appContext: AppContext
    private let showsContextChips: Bool
    private let onSelectSecret: ((SecretMetadata) -> Void)?

    public init(
        dependencies: BovedaDependencies,
        appContext: AppContext,
        showsContextChips: Bool = true,
        onSelectSecret: ((SecretMetadata) -> Void)? = nil
    ) {
        self._viewModel = State(
            initialValue: BrowseViewModel(
                dependencies: dependencies,
                appContext: appContext
            )
        )
        self.dependencies = dependencies
        self.appContext = appContext
        self.showsContextChips = showsContextChips
        self.onSelectSecret = onSelectSecret
    }

    private var contextTaskKey: String {
        "\(appContext.resolvedProjectSlug ?? "")/\(appContext.resolvedEnvironmentSlug ?? "")"
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                headerSection
                statusBanners

                if viewModel.isSearchActive {
                    BrowseSearchResultsView(
                        viewModel: viewModel,
                        environmentLabel: appContext.displayEnvironmentName,
                        onSelectSecret: onSelectSecret,
                        onRequestDeleteFolder: { folderPendingDelete = $0 },
                        onRequestDeleteSecret: { secretPendingDelete = $0 }
                    )
                } else {
                    browseContentSection
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .toolbar {
            if !showsContextChips {
                ToolbarItem(placement: .primaryAction) {
                    addActionMenu
                }
            }
        }
        .task {
            await viewModel.loadInitialIfNeeded()
        }
        .onChange(of: contextTaskKey) { _, _ in
            Task {
                viewModel.currentPath = .root
                viewModel.clearSearch()
                await viewModel.refresh()
            }
        }
        .onChange(of: viewModel.searchText) { _, _ in
            Task {
                await viewModel.performSearch()
            }
        }
        .refreshable {
            await viewModel.refreshFromRemote()
        }
        .navigationDestination(for: SecretMetadata.self) { secret in
            SecretDetailView(
                metadata: secret,
                dependencies: dependencies,
                appContext: appContext,
                onSecretChanged: { Task { await viewModel.refresh() } },
                onSecretDeleted: { Task { await viewModel.refresh() } }
            )
        }
        .sheet(isPresented: $isShowingContextSwitcher) {
            ContextSwitcherSheet(
                appContext: appContext,
                projectsRepository: dependencies.projects
            ) { projectSlug, environmentSlug in
                Task {
                    await viewModel.selectContext(
                        projectSlug: projectSlug,
                        environmentSlug: environmentSlug
                    )
                }
            }
        }
        .sheet(isPresented: $isShowingCreateFolderSheet) {
            BrowseCreateFolderSheet(
                parentPath: viewModel.currentPath,
                isOffline: viewModel.isOffline,
                folderName: $newFolderName,
                onCancel: { isShowingCreateFolderSheet = false },
                onCreate: { name in
                    let created = await viewModel.createFolder(named: name)
                    if created {
                        isShowingCreateFolderSheet = false
                    }
                }
            )
        }
        .sheet(isPresented: $isShowingCreateSecretSheet) {
            if let project = appContext.resolvedProjectSlug,
               let environment = appContext.resolvedEnvironmentSlug {
                SecretEditorView(
                    mode: .create(initialPath: viewModel.currentPath),
                    project: project,
                    environment: environment,
                    dependencies: dependencies,
                    appContext: appContext
                ) { _ in
                    Task { await viewModel.refresh() }
                }
            }
        }
        .sheet(item: $folderPendingDelete) { folder in
            deleteFolderSheet(folder)
        }
        .sheet(item: $secretPendingDelete) { secret in
            deleteSecretSheet(secret)
        }
    }
}

private extension BrowseView {
    @ViewBuilder
    var statusBanners: some View {
        if viewModel.isOffline {
            OfflineReadOnlyBanner(
                onRetry: {
                    Task { await viewModel.retryOnline() }
                }
            )
            .accessibilityIdentifier("browse-offline-banner")
        }

        if let reason = viewModel.policyDeniedReason {
            PolicyDeniedBanner(reason: reason)
                .accessibilityIdentifier("browse-policy-denied-banner")
        } else if let errorMessage = viewModel.errorMessage {
            BovedaBanner(
                tone: .danger,
                title: "Unable to load secrets",
                detail: errorMessage
            )
        }
    }

    var headerSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            if showsContextChips {
                ContextChipBar(
                    projectName: appContext.displayProjectName,
                    environmentName: appContext.displayEnvironmentName,
                    isOnline: !viewModel.isOffline,
                    onTapContext: {
                        isShowingContextSwitcher = true
                    },
                    trailing: {
                        addActionMenu
                    }
                )
                .accessibilityIdentifier("browse-context-chip-bar")
            }

            Text("Secrets")
                .font(BovedaTypography.largeTitle)
                .foregroundStyle(viewModel.isOffline ? BovedaColors.textSecondary : BovedaColors.textPrimary)

            BrowseSearchField(
                searchText: $viewModel.searchText,
                isSearchActive: viewModel.isSearchActive,
                onClear: { viewModel.clearSearch() }
            )

            if !viewModel.isSearchActive {
                BrowseBreadcrumbBar(viewModel: viewModel)
            }
        }
    }

    var addActionMenu: some View {
        Menu {
            Button {
                isShowingCreateSecretSheet = true
            } label: {
                Label("New Secret", systemImage: "key.fill")
            }
            .disabled(!viewModel.canMutate)

            Button {
                newFolderName = ""
                isShowingCreateFolderSheet = true
            } label: {
                Label("New Folder", systemImage: "folder.badge.plus")
            }
            .disabled(!viewModel.canMutate)
        } label: {
            Image(systemName: "plus")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(viewModel.canMutate ? BovedaColors.accent : BovedaColors.textTertiary)
                .frame(width: 34, height: 34)
                .background(
                    Circle()
                        .fill(
                            viewModel.canMutate
                                ? BovedaColors.accent.opacity(0.16)
                                : BovedaColors.surfaceSubtle
                        )
                )
        }
        .disabled(!viewModel.canMutate)
        .accessibilityLabel(viewModel.isOffline ? "Adding is unavailable offline" : "Add secret or folder")
        .accessibilityIdentifier("browse-add-menu")
    }

    @ViewBuilder
    var browseContentSection: some View {
        if appContext.resolvedProjectSlug == nil || appContext.resolvedEnvironmentSlug == nil {
            BovedaEmptyStateView(
                systemImage: "square.stack.3d.up",
                title: "No context selected",
                message: "Choose a project and environment to browse secrets.",
                actionTitle: "Select Context"
            ) {
                isShowingContextSwitcher = true
            }
        } else if viewModel.isLoading && viewModel.folders.isEmpty && viewModel.secrets.isEmpty {
            BovedaLoadingView("Loading secrets…")
        } else if viewModel.folders.isEmpty && viewModel.secrets.isEmpty && viewModel.policyDeniedReason == nil {
            BovedaEmptyStateView(
                systemImage: "lock.open",
                title: "This folder is empty",
                message: viewModel.isOffline
                    ? "No cached secrets in \(viewModel.currentPath.rawValue)."
                    : "Create a secret or subfolder in \(viewModel.currentPath.rawValue).",
                actionTitle: viewModel.canMutate ? "New Secret" : nil
            ) {
                isShowingCreateSecretSheet = true
            }
        } else {
            folderAndSecretSections
        }
    }

    var folderAndSecretSections: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.large) {
            if !viewModel.folders.isEmpty {
                VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                    BovedaSectionHeader("Folders")
                    VStack(spacing: BovedaSpacing.xSmall) {
                        ForEach(viewModel.folders) { folder in
                            BrowseFolderRow(
                                folder: folder,
                                showsFullPath: false,
                                isOffline: viewModel.isOffline,
                                onOpen: { Task { await viewModel.navigate(to: folder.path) } },
                                onDelete: { folderPendingDelete = folder }
                            )
                        }
                    }
                }
            }

            if !viewModel.secrets.isEmpty {
                VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                    BovedaSectionHeader(viewModel.isOffline ? "Cached metadata" : "Secrets")
                    VStack(spacing: BovedaSpacing.xSmall) {
                        ForEach(viewModel.secrets) { secret in
                            BrowseSecretRow(
                                secret: secret,
                                showsPath: false,
                                isOffline: viewModel.isOffline,
                                onSelectSecret: onSelectSecret,
                                onDelete: { secretPendingDelete = secret }
                            )
                        }
                    }
                }
            }
        }
    }

    func deleteFolderSheet(_ folder: Folder) -> some View {
        DangerConfirmSheet(
            title: "Delete folder?",
            targetLabel: folder.path.rawValue,
            consequences: [
                "Deletes folder \(folder.path.rawValue) in \(appContext.displayEnvironmentName).",
                folder.secretCount > 0
                    ? "This folder contains \(folder.secretCount) secret(s) and will be deleted recursively."
                    : "Empty folder will be removed immediately.",
            ],
            confirmButtonTitle: "Delete with Face ID",
            onConfirm: {
                try await viewModel.deleteFolder(folder, recursive: folder.secretCount > 0)
            }
        )
    }

    func deleteSecretSheet(_ secret: SecretMetadata) -> some View {
        DangerConfirmSheet(
            title: "Delete secret?",
            targetLabel: "\(secret.path.rawValue)/\(secret.name)",
            consequences: [
                "Permanently removes \(secret.name) and all \(secret.version) version(s).",
                "Workloads reading this secret will receive 404 Not Found.",
            ],
            confirmButtonTitle: "Delete with Face ID",
            onConfirm: {
                try await viewModel.deleteSecret(secret)
            }
        )
    }
}

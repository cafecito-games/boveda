// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation

/// View model coordinating folder navigation, scoped metadata search, offline read-only state,
/// and biometric-gated folder/secret mutations on the Browse tab.
@Observable
public final class BrowseViewModel {
    public static let metadataSearchNotice =
        "Metadata search only — secret values are never cached or indexed."

    public let appContext: AppContext
    let dependencies: BovedaDependencies

    public var currentPath: SecretPath
    public private(set) var folders: [Folder]
    public private(set) var secrets: [SecretMetadata]

    public var searchText: String
    public private(set) var isSearching: Bool
    public private(set) var searchFolderResults: [Folder]
    public private(set) var searchSecretResults: [SecretMetadata]

    public private(set) var isLoading: Bool
    public private(set) var lastLoadedAt: Date?
    public var errorMessage: String?
    public var policyDeniedReason: String?

    public init(
        dependencies: BovedaDependencies,
        appContext: AppContext,
        initialPath: SecretPath = .root
    ) {
        self.dependencies = dependencies
        self.appContext = appContext
        self.currentPath = initialPath
        self.folders = []
        self.secrets = []
        self.searchText = ""
        self.isSearching = false
        self.searchFolderResults = []
        self.searchSecretResults = []
        self.isLoading = false
    }

    public var isOffline: Bool {
        appContext.isOffline
    }

    public var isSearchActive: Bool {
        !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public var canMutate: Bool {
        !appContext.isOffline
            && appContext.resolvedProjectSlug != nil
            && appContext.resolvedEnvironmentSlug != nil
    }

    /// Ordered breadcrumb path hierarchy from root `"/"` down to `currentPath`.
    public var breadcrumbSegments: [SecretPath] {
        guard !currentPath.isRoot else {
            return [.root]
        }
        var result: [SecretPath] = [.root]
        var cursor = SecretPath.root
        for component in currentPath.components {
            cursor = cursor.appending(component)
            result.append(cursor)
        }
        return result
    }

    /// Loads available projects if none are loaded yet, then loads the active folder contents.
    public func loadInitialIfNeeded() async {
        if appContext.projects.isEmpty {
            await appContext.loadProjects(using: dependencies.projects)
        }
        await refresh()
    }

    /// Retries loading projects and current folder contents to recover from offline mode.
    public func retryOnline() async {
        await appContext.loadProjects(using: dependencies.projects)
        await refresh()
    }

    /// Refreshes child folders and secret metadata at `currentPath` without fetching secret values.
    public func refresh() async {
        guard
            let project = appContext.resolvedProjectSlug,
            let environment = appContext.resolvedEnvironmentSlug
        else {
            folders = []
            secrets = []
            clearErrors()
            return
        }

        isLoading = true
        clearErrors()
        defer { isLoading = false }

        do {
            async let fetchedFolders = dependencies.folders.listFolders(
                project: project,
                environment: environment,
                path: currentPath,
                recursive: false
            )
            async let fetchedSecrets = dependencies.secrets.listSecrets(
                project: project,
                environment: environment,
                path: currentPath,
                recursive: false,
                includeValues: false
            )

            let (rawFolders, rawSecrets) = try await (fetchedFolders, fetchedSecrets)
            folders = rawFolders
                .filter { $0.path != currentPath && $0.path.parent == currentPath }
                .sorted { $0.path < $1.path }
            secrets = rawSecrets
                .map(\.metadata)
                .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            lastLoadedAt = Date()
        } catch let error as BovedaError {
            await handleError(error, clearContentOnForbidden: true)
        } catch {
            errorMessage = error.localizedDescription
        }

        if isSearchActive {
            await performSearch()
        }
    }

    /// Navigates to `path`, clears any active search query, and refreshes contents.
    public func navigate(to path: SecretPath) async {
        currentPath = path
        clearSearch()
        await refresh()
    }

    /// Navigates to the parent folder if not already at root.
    public func navigateUp() async {
        guard let parent = currentPath.parent else {
            return
        }
        await navigate(to: parent)
    }

    /// Updates the global project/environment context and resets navigation to root.
    public func selectContext(projectSlug: String, environmentSlug: String?) async {
        appContext.select(projectSlug: projectSlug, environmentSlug: environmentSlug)
        currentPath = .root
        clearSearch()
        await refresh()
    }

    public func clearSearch() {
        searchText = ""
        searchFolderResults = []
        searchSecretResults = []
        isSearching = false
    }

    func clearErrors() {
        errorMessage = nil
        policyDeniedReason = nil
    }

    func handleError(_ error: BovedaError, clearContentOnForbidden: Bool) async {
        switch error {
        case .forbidden(let reason):
            policyDeniedReason = reason
            if clearContentOnForbidden {
                folders = []
                secrets = []
            }
        case .credentialInvalidated(let reason):
            errorMessage = error.localizedDescription
            await dependencies.onCredentialInvalidated(reason)
        case .networkUnavailable, .offlineReadOnly:
            appContext.isOffline = true
        default:
            errorMessage = error.localizedDescription
        }
    }

    func setSearchState(isSearching: Bool, folders: [Folder]? = nil, secrets: [SecretMetadata]? = nil) {
        self.isSearching = isSearching
        if let folders {
            self.searchFolderResults = folders
        }
        if let secrets {
            self.searchSecretResults = secrets
        }
    }
}

public extension BrowseViewModel {
    /// Runs a recursive metadata-only search scoped to the active project and environment.
    func performSearch() async {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else {
            setSearchState(isSearching: false, folders: [], secrets: [])
            return
        }
        guard
            let project = appContext.resolvedProjectSlug,
            let environment = appContext.resolvedEnvironmentSlug
        else {
            setSearchState(isSearching: false, folders: [], secrets: [])
            return
        }

        setSearchState(isSearching: true)
        clearErrors()
        defer { setSearchState(isSearching: false) }

        do {
            async let allFolders = dependencies.folders.listFolders(
                project: project,
                environment: environment,
                path: .root,
                recursive: true
            )
            async let allSecrets = dependencies.secrets.listSecrets(
                project: project,
                environment: environment,
                path: .root,
                recursive: true,
                includeValues: false
            )

            let (fetchedFolders, fetchedSecrets) = try await (allFolders, allSecrets)
            let matchedFolders = Self.filterAndSortFolders(fetchedFolders, query: query)
            let matchedSecrets = Self.filterAndSortSecrets(fetchedSecrets, query: query)
            setSearchState(isSearching: false, folders: matchedFolders, secrets: matchedSecrets)
        } catch let error as BovedaError {
            await handleError(error, clearContentOnForbidden: false)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Creates a folder beneath `currentPath` (or at an absolute path when prefixed with `/`).
    @discardableResult
    func createFolder(named rawName: String) async -> Bool {
        clearErrors()
        guard !appContext.isOffline else {
            errorMessage = BovedaError.offlineReadOnly.localizedDescription
            return false
        }
        guard
            let project = appContext.resolvedProjectSlug,
            let environment = appContext.resolvedEnvironmentSlug
        else {
            errorMessage = "Select a project and environment first."
            return false
        }

        let trimmed = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            errorMessage = "Enter a folder name."
            return false
        }

        let targetPath = trimmed.hasPrefix("/") ? SecretPath(trimmed) : currentPath.appending(trimmed)
        guard !targetPath.isRoot else {
            errorMessage = "Enter a valid subfolder name."
            return false
        }

        do {
            _ = try await dependencies.folders.createFolder(
                project: project,
                environment: environment,
                path: targetPath
            )
            await refresh()
            return true
        } catch let error as BovedaError {
            await handleError(error, clearContentOnForbidden: false)
            return false
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
    }

    /// Deletes a folder after requiring biometric confirmation.
    func deleteFolder(_ folder: Folder, recursive: Bool = false) async throws {
        clearErrors()
        guard !appContext.isOffline else {
            throw BovedaError.offlineReadOnly
        }
        guard
            let project = appContext.resolvedProjectSlug,
            let environment = appContext.resolvedEnvironmentSlug
        else {
            throw BovedaError.invalidInput(message: "Select a project and environment first.")
        }

        try await dependencies.biometricGate.authenticate(
            reason: "Delete folder \(folder.path.rawValue)"
        )

        do {
            try await dependencies.folders.deleteFolder(
                project: project,
                environment: environment,
                path: folder.path,
                recursive: recursive
            )
            await refresh()
        } catch let error as BovedaError {
            await handleError(error, clearContentOnForbidden: false)
            throw error
        }
    }

    /// Deletes a secret after requiring biometric confirmation.
    func deleteSecret(_ secret: SecretMetadata) async throws {
        clearErrors()
        guard !appContext.isOffline else {
            throw BovedaError.offlineReadOnly
        }

        try await dependencies.biometricGate.authenticate(
            reason: "Delete secret \(secret.name)"
        )

        do {
            try await dependencies.secrets.deleteSecret(
                project: secret.project,
                environment: secret.environment,
                path: secret.path,
                name: secret.name
            )
            await refresh()
        } catch let error as BovedaError {
            await handleError(error, clearContentOnForbidden: false)
            throw error
        }
    }

    private static func filterAndSortFolders(_ folders: [Folder], query: String) -> [Folder] {
        let filtered: [Folder] = folders.filter { folder in
            !folder.path.isRoot && folder.path.rawValue.localizedCaseInsensitiveContains(query)
        }
        return filtered.sorted { lhs, rhs in
            lhs.path < rhs.path
        }
    }

    private static func filterAndSortSecrets(_ records: [SecretRecord], query: String) -> [SecretMetadata] {
        let metadata: [SecretMetadata] = records.map(\.metadata)
        let filtered: [SecretMetadata] = metadata.filter { item in
            matchesSearchQuery(item, query: query)
        }
        return filtered.sorted { lhs, rhs in
            if lhs.path != rhs.path {
                return lhs.path < rhs.path
            }
            return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
        }
    }

    private static func matchesSearchQuery(_ metadata: SecretMetadata, query: String) -> Bool {
        metadata.name.localizedCaseInsensitiveContains(query)
            || metadata.path.rawValue.localizedCaseInsensitiveContains(query)
            || (metadata.notes?.localizedCaseInsensitiveContains(query) ?? false)
            || (metadata.contentType?.localizedCaseInsensitiveContains(query) ?? false)
    }
}

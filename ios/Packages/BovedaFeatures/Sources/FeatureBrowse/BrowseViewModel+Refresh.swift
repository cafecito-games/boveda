// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

nonisolated struct BrowseRefreshResult: Sendable {
    let folders: [Folder]
    let secrets: [SecretRecord]
}

nonisolated private struct BrowseRefreshRequest: Sendable {
    let generation: UInt64
    let project: String
    let environment: String
    let path: SecretPath
    let forceRemote: Bool
}

nonisolated private enum BrowseRefreshOutcome: Sendable {
    case success(BrowseRefreshResult)
    case failure(BovedaError)
    case unexpectedFailure(String)
    case cancelled
}

extension BrowseViewModel {
    func refresh(forceRemote: Bool) async {
        guard let request = beginRefresh(forceRemote: forceRemote) else {
            return
        }
        let task = makeRefreshTask(for: request)
        activeRefreshTask = task
        let outcome = await awaitRefreshTask(task)
        guard request.generation == refreshGeneration else {
            return
        }
        activeRefreshTask = nil
        isLoading = false
        await commitRefresh(outcome, request: request)
    }

    private func beginRefresh(forceRemote: Bool) -> BrowseRefreshRequest? {
        refreshGeneration &+= 1
        activeRefreshTask?.cancel()
        guard
            let project = appContext.resolvedProjectSlug,
            let environment = appContext.resolvedEnvironmentSlug
        else {
            activeRefreshTask = nil
            isLoading = false
            folders = []
            secrets = []
            clearErrors()
            return nil
        }

        isLoading = true
        clearErrors()
        return BrowseRefreshRequest(
            generation: refreshGeneration,
            project: project,
            environment: environment,
            path: currentPath,
            forceRemote: forceRemote
        )
    }

    private func makeRefreshTask(for request: BrowseRefreshRequest) -> Task<BrowseRefreshResult, Error> {
        Task { [dependencies] in
            if request.forceRemote {
                async let folders = dependencies.folders.refreshFolders(
                    project: request.project,
                    environment: request.environment,
                    path: request.path,
                    recursive: false
                )
                async let secrets = dependencies.secrets.refreshSecrets(
                    project: request.project,
                    environment: request.environment,
                    path: request.path,
                    recursive: false,
                    includeValues: false
                )
                return try await BrowseRefreshResult(folders: folders, secrets: secrets)
            }

            async let folders = dependencies.folders.listFolders(
                project: request.project,
                environment: request.environment,
                path: request.path,
                recursive: false
            )
            async let secrets = dependencies.secrets.listSecrets(
                project: request.project,
                environment: request.environment,
                path: request.path,
                recursive: false,
                includeValues: false
            )
            return try await BrowseRefreshResult(folders: folders, secrets: secrets)
        }
    }

    private func awaitRefreshTask(_ task: Task<BrowseRefreshResult, Error>) async -> BrowseRefreshOutcome {
        do {
            return try await withTaskCancellationHandler {
                .success(try await task.value)
            } onCancel: {
                task.cancel()
            }
        } catch let error as BovedaError {
            return error == .cancelled ? .cancelled : .failure(error)
        } catch is CancellationError {
            return .cancelled
        } catch {
            return .unexpectedFailure(error.localizedDescription)
        }
    }

    private func commitRefresh(_ outcome: BrowseRefreshOutcome, request: BrowseRefreshRequest) async {
        switch outcome {
        case .success(let result):
            folders = result.folders
                .filter { $0.path != request.path && $0.path.parent == request.path }
                .sorted { $0.path < $1.path }
            secrets = result.secrets
                .map(\.metadata)
                .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            lastLoadedAt = Date()
            if isSearchActive {
                await performSearch()
            }
        case .failure(let error):
            await handleError(error, clearContentOnForbidden: true)
        case .unexpectedFailure(let message):
            errorMessage = message
        case .cancelled:
            break
        }
    }
}

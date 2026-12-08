// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import SwiftUI

struct BrowseSearchField: View {
    @Binding var searchText: String
    let isSearchActive: Bool
    let onClear: () -> Void

    var body: some View {
        HStack(spacing: BovedaSpacing.small) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(BovedaColors.textSecondary)

            TextField("Search this environment", text: $searchText)
                .font(BovedaTypography.subheadline)
                .foregroundStyle(BovedaColors.textPrimary)
                .autocorrectionDisabled(true)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .accessibilityIdentifier("browse-search-field")

            if isSearchActive {
                Button(action: onClear) {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(BovedaColors.textSecondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear search")
                .accessibilityIdentifier("browse-search-clear-button")
            }
        }
        .padding(.horizontal, BovedaSpacing.medium)
        .frame(minHeight: 40)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(BovedaColors.surfaceElevated)
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .strokeBorder(
                    isSearchActive ? BovedaColors.accent.opacity(0.4) : BovedaColors.hairline,
                    lineWidth: 1
                )
        )
    }
}

struct BrowseBreadcrumbBar: View {
    let viewModel: BrowseViewModel

    var body: some View {
        HStack(spacing: BovedaSpacing.xSmall) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: BovedaSpacing.xSmall) {
                    ForEach(Array(viewModel.breadcrumbSegments.enumerated()), id: \.element) { index, segment in
                        if index > 0 {
                            Text("/")
                                .font(BovedaTypography.monoCaption)
                                .foregroundStyle(BovedaColors.textTertiary)
                        }

                        let isCurrent = segment == viewModel.currentPath
                        Button {
                            Task {
                                await viewModel.navigate(to: segment)
                            }
                        } label: {
                            Text(segment.isRoot ? "/" : segment.lastComponent)
                                .font(BovedaTypography.monoCaption)
                                .foregroundStyle(isCurrent ? BovedaColors.textPrimary : BovedaColors.accent)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 3)
                                .background(
                                    RoundedRectangle(cornerRadius: BovedaRadius.xSmall, style: .continuous)
                                        .fill(isCurrent ? BovedaColors.surfaceElevated : Color.clear)
                                )
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("browse-breadcrumb-\(segment.rawValue)")
                    }
                }
            }

            Spacer(minLength: BovedaSpacing.small)

            Text(folderSummaryText)
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textTertiary)
                .lineLimit(1)
        }
    }

    private var folderSummaryText: String {
        let secretLabel = viewModel.secrets.count == 1 ? "1 secret" : "\(viewModel.secrets.count) secrets"
        let folderLabel = viewModel.folders.count == 1 ? "1 folder" : "\(viewModel.folders.count) folders"
        return "\(secretLabel) · \(folderLabel)"
    }
}

struct BrowseSearchResultsView: View {
    let viewModel: BrowseViewModel
    let environmentLabel: String
    let onSelectSecret: ((SecretMetadata) -> Void)?
    let onRequestDeleteFolder: (Folder) -> Void
    let onRequestDeleteSecret: (SecretMetadata) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            HStack(spacing: BovedaSpacing.small) {
                Image(systemName: "info.circle")
                    .font(.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
                Text(BrowseViewModel.metadataSearchNotice)
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            }
            .padding(BovedaSpacing.medium)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .fill(BovedaColors.surfaceSubtle)
            )
            .accessibilityIdentifier("browse-metadata-search-notice")

            if viewModel.isSearching {
                BovedaLoadingView("Searching metadata…")
            } else if viewModel.searchFolderResults.isEmpty && viewModel.searchSecretResults.isEmpty {
                BovedaEmptyStateView(
                    systemImage: "magnifyingglass",
                    title: "No metadata matches",
                    message: "No folder or secret names, paths, or notes matched \"\(viewModel.searchText)\"."
                )
            } else {
                matchingResultsSections
            }
        }
    }

    private var matchingResultsSections: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            if !viewModel.searchFolderResults.isEmpty {
                VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                    BovedaSectionHeader("Matching folders")
                    VStack(spacing: BovedaSpacing.xSmall) {
                        ForEach(viewModel.searchFolderResults) { folder in
                            BrowseFolderRow(
                                folder: folder,
                                showsFullPath: true,
                                isOffline: viewModel.isOffline,
                                onOpen: { Task { await viewModel.navigate(to: folder.path) } },
                                onDelete: { onRequestDeleteFolder(folder) }
                            )
                        }
                    }
                }
            }

            if !viewModel.searchSecretResults.isEmpty {
                VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                    let count = viewModel.searchSecretResults.count
                    let label = count == 1 ? "1 match" : "\(count) matches"
                    BovedaSectionHeader("\(label) · \(environmentLabel)")

                    VStack(spacing: BovedaSpacing.xSmall) {
                        ForEach(viewModel.searchSecretResults) { secret in
                            BrowseSecretRow(
                                secret: secret,
                                showsPath: true,
                                isOffline: viewModel.isOffline,
                                onSelectSecret: onSelectSecret,
                                onDelete: { onRequestDeleteSecret(secret) }
                            )
                        }
                    }
                }
            }
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import SwiftUI

struct BrowseFolderRow: View {
    let folder: Folder
    let showsFullPath: Bool
    let isOffline: Bool
    let onOpen: () -> Void
    let onDelete: () -> Void

    var body: some View {
        Button(action: onOpen) {
            HStack(spacing: BovedaSpacing.medium) {
                Image(systemName: "folder")
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(BovedaColors.accent)

                Text(showsFullPath ? folder.path.rawValue : folder.path.lastComponent)
                    .font(BovedaTypography.monoBody)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .lineLimit(1)

                Spacer()

                if folder.secretCount > 0 {
                    Text("\(folder.secretCount)")
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(BovedaColors.textTertiary)
            }
            .padding(.horizontal, BovedaSpacing.medium)
            .frame(minHeight: 50)
            .background(
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .fill(BovedaColors.surface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                    .strokeBorder(BovedaColors.hairline, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .contextMenu {
            if !isOffline {
                Button(role: .destructive, action: onDelete) {
                    Label("Delete Folder", systemImage: "trash")
                }
            }
        }
        .accessibilityIdentifier("browse-folder-row-\(folder.path.rawValue)")
    }
}

struct BrowseSecretRow: View {
    let secret: SecretMetadata
    let showsPath: Bool
    let isOffline: Bool
    let onSelectSecret: ((SecretMetadata) -> Void)?
    let onDelete: () -> Void

    var body: some View {
        Group {
            if let onSelectSecret {
                Button {
                    onSelectSecret(secret)
                } label: {
                    rowContent
                }
                .buttonStyle(.plain)
            } else {
                NavigationLink(value: secret) {
                    rowContent
                }
                .buttonStyle(.plain)
            }
        }
        .contextMenu {
            if !isOffline {
                Button(role: .destructive, action: onDelete) {
                    Label("Delete Secret", systemImage: "trash")
                }
            }
        }
        .accessibilityIdentifier("browse-secret-row-\(secret.name)")
    }

    private var rowContent: some View {
        HStack(spacing: BovedaSpacing.medium) {
            Image(systemName: "lock")
                .font(.system(size: 15, weight: .medium))
                .foregroundStyle(isOffline ? BovedaColors.textTertiary : BovedaColors.textSecondary)

            VStack(alignment: .leading, spacing: 3) {
                Text(secret.name)
                    .font(BovedaTypography.monoBody)
                    .foregroundStyle(isOffline ? BovedaColors.textSecondary : BovedaColors.textPrimary)
                    .lineLimit(1)

                if showsPath {
                    Text(secret.path.rawValue)
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textTertiary)
                        .lineLimit(1)
                }

                HStack(spacing: BovedaSpacing.xSmall) {
                    BovedaBadge("v\(secret.version)", tone: .neutral, isMonospace: true)
                    if let contentType = secret.contentType, !contentType.isEmpty {
                        Text(contentType)
                            .font(BovedaTypography.monoCaption)
                            .foregroundStyle(BovedaColors.textSecondary)
                            .lineLimit(1)
                    }
                    Text("· \(secret.byteLength) bytes")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }
            }

            Spacer(minLength: BovedaSpacing.small)

            Text("••••••")
                .font(BovedaTypography.monoCaption)
                .tracking(1.5)
                .foregroundStyle(BovedaColors.textTertiary)

            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(BovedaColors.textTertiary)
        }
        .padding(.horizontal, BovedaSpacing.medium)
        .padding(.vertical, 10)
        .frame(minHeight: 62)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(isOffline ? BovedaColors.surfaceSubtle : BovedaColors.surface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .strokeBorder(BovedaColors.hairline, lineWidth: 1)
        )
    }
}

struct BrowseCreateFolderSheet: View {
    let parentPath: SecretPath
    let isOffline: Bool
    @Binding var folderName: String
    let onCancel: () -> Void
    let onCreate: (String) async -> Void

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                    BovedaSectionHeader("Parent path")
                    Text(parentPath.rawValue)
                        .font(BovedaTypography.monoSubheadline)
                        .foregroundStyle(BovedaColors.textSecondary)
                }

                VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                    BovedaSectionHeader("Folder name")
                    TextField("database", text: $folderName)
                        .font(BovedaTypography.monoBody)
                        .foregroundStyle(BovedaColors.textPrimary)
                        .autocorrectionDisabled(true)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .padding(.horizontal, BovedaSpacing.medium)
                        .frame(minHeight: 44)
                        .background(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .fill(BovedaColors.surface)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                        )
                        .accessibilityIdentifier("create-folder-name-field")
                }

                Spacer()
            }
            .padding(BovedaSpacing.screenHorizontal)
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("New folder")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        let candidate = folderName
                        Task {
                            await onCreate(candidate)
                        }
                    }
                    .disabled(
                        isOffline || folderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )
                    .accessibilityIdentifier("create-folder-submit-button")
                }
            }
        }
    }
}

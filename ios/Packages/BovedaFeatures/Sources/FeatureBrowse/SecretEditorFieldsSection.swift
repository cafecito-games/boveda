// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import SwiftUI

struct SecretEditorFieldsSection: View {
    @Bindable var viewModel: SecretEditorViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.large) {
            nameSection
            valueSection
            metadataFieldsSection
            createFoldersSection

            if let expectedVersion = viewModel.expectedVersion {
                expectedVersionNotice(expectedVersion)
            }
        }
    }

    private var nameSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
            BovedaSectionHeader("Name")

            if viewModel.isEditing {
                Text(viewModel.name)
                    .font(BovedaTypography.monoBody)
                    .foregroundStyle(BovedaColors.textSecondary)
                    .frame(maxWidth: .infinity, minHeight: 42, alignment: .leading)
                    .padding(.horizontal, BovedaSpacing.medium)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(BovedaColors.surfaceSubtle)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .strokeBorder(BovedaColors.hairline, lineWidth: 1)
                    )

                Text("Renaming is a delete plus a create, so it is not offered here.")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            } else {
                TextField("DATABASE_URL", text: $viewModel.name)
                    .font(BovedaTypography.monoBody)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .autocorrectionDisabled(true)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .disabled(viewModel.isOffline)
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
                    .accessibilityIdentifier("secret-editor-name-field")
            }
        }
    }

    private var valueSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
            BovedaSectionHeader("Value") {
                Picker("Encoding", selection: $viewModel.encoding) {
                    Text("UTF-8").tag(SecretEncoding.utf8)
                    Text("Base64").tag(SecretEncoding.base64)
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 180)
                .disabled(viewModel.isOffline)
                .accessibilityIdentifier("secret-editor-encoding-picker")
            }

            TextEditor(text: $viewModel.valueText)
                .font(BovedaTypography.monoSubheadline)
                .foregroundStyle(BovedaColors.accentSoft)
                .scrollContentBackground(.hidden)
                .autocorrectionDisabled(true)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .disabled(viewModel.isOffline)
                .padding(BovedaSpacing.medium)
                .frame(minHeight: 132)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.groundDeep)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .strokeBorder(
                            viewModel.isOffline ? BovedaColors.hairline : BovedaColors.accent.opacity(0.38),
                            lineWidth: 1
                        )
                )
                .accessibilityIdentifier("secret-editor-value-field")

            valueByteCountCaption
        }
    }

    @ViewBuilder
    private var valueByteCountCaption: some View {
        if let byteCount = viewModel.draftByteCount {
            if let previous = viewModel.previousByteCount {
                Text("\(byteCount) bytes · was \(previous) bytes · held in memory only")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            } else {
                Text("\(byteCount) bytes · held in memory only")
                    .font(BovedaTypography.caption)
                    .foregroundStyle(BovedaColors.textTertiary)
            }
        } else {
            Text("Invalid base64 encoding. Provide standard RFC 4648 base64 bytes.")
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.danger)
        }
    }

    private var metadataFieldsSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.medium) {
            HStack(spacing: BovedaSpacing.medium) {
                VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                    BovedaSectionHeader("Content type")
                    TextField("text/plain", text: $viewModel.contentType)
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textPrimary)
                        .autocorrectionDisabled(true)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .disabled(viewModel.isOffline)
                        .padding(.horizontal, BovedaSpacing.medium)
                        .frame(minHeight: 42)
                        .background(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .fill(BovedaColors.surface)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                        )
                        .accessibilityIdentifier("secret-editor-content-type-field")
                }

                VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                    BovedaSectionHeader("Path")
                    TextField("/", text: $viewModel.pathText)
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textPrimary)
                        .autocorrectionDisabled(true)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .disabled(viewModel.isOffline || viewModel.isEditing)
                        .padding(.horizontal, BovedaSpacing.medium)
                        .frame(minHeight: 42)
                        .background(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .fill(viewModel.isEditing ? BovedaColors.surfaceSubtle : BovedaColors.surface)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                        )
                        .accessibilityIdentifier("secret-editor-path-field")
                }
            }

            VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                BovedaSectionHeader("Notes")
                TextField("Optional context for operators", text: $viewModel.notes)
                    .font(BovedaTypography.subheadline)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .disabled(viewModel.isOffline)
                    .padding(.horizontal, BovedaSpacing.medium)
                    .frame(minHeight: 42)
                    .background(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .fill(BovedaColors.surface)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                            .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                    )
                    .accessibilityIdentifier("secret-editor-notes-field")
            }
        }
    }

    private var createFoldersSection: some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            Toggle(isOn: $viewModel.createFolders) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Create missing folders")
                        .font(BovedaTypography.subheadlineStrong)
                        .foregroundStyle(BovedaColors.textPrimary)
                    Text("Automatically create intermediate folders in \(viewModel.normalizedPath.rawValue).")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textSecondary)
                }
            }
            .tint(BovedaColors.accent)
            .disabled(viewModel.isOffline)
            .accessibilityIdentifier("secret-editor-create-folders-toggle")
        }
    }

    private func expectedVersionNotice(_ version: Int) -> some View {
        BovedaBanner(
            tone: .info,
            title: "Optimistic concurrency enabled",
            detail: "Writing against expected_version \(version), producing v\(version + 1). "
                + "If another writer updates first, the save is rejected rather than overwritten.",
            systemImage: "checkmark.shield"
        )
    }
}

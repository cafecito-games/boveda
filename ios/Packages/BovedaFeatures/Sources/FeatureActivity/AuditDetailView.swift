// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import Foundation
import SwiftUI

/// Detail screen for a single sanitized `AuditEvent` displaying safe metadata only.
public struct AuditDetailView: View {
    private let event: AuditEvent
    private let onCopyJSON: (() async -> Void)?

    @State private var didCopyJSON = false

    public init(event: AuditEvent, onCopyJSON: (() async -> Void)? = nil) {
        self.event = event
        self.onCopyJSON = onCopyJSON
    }

    private var snapshot: AuditEventDetailSnapshot {
        AuditEventDetailSnapshot(event: event)
    }

    private var outcomeTone: BovedaBadge.Tone {
        switch event.outcome.lowercased() {
        case "allowed", "ok", "success":
            return .success
        case "denied", "error", "failed":
            return .danger
        default:
            return .neutral
        }
    }

    private var actionTone: BovedaBadge.Tone {
        switch snapshot.actionBadgeLabel {
        case "WRITE":
            return .success
        case "DELETE":
            return .danger
        case "ROLLBACK":
            return .warning
        case "READ":
            return .accent
        default:
            return .neutral
        }
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                headerSection
                whenAndWhereSection
                whoSection
                resultSection
                sanitizationBanner

                if let onCopyJSON {
                    Button {
                        Task {
                            await onCopyJSON()
                            didCopyJSON = true
                        }
                    } label: {
                        HStack(spacing: BovedaSpacing.small) {
                            Image(systemName: didCopyJSON ? "checkmark" : "doc.on.doc")
                            Text(didCopyJSON ? "Copied event JSON" : "Copy event as JSON")
                        }
                        .font(BovedaTypography.bodyStrong)
                        .foregroundStyle(BovedaColors.textPrimary)
                        .frame(maxWidth: .infinity, minHeight: 46)
                        .background(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .fill(BovedaColors.surfaceElevated)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                                .strokeBorder(BovedaColors.hairlineStrong, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Audit Event")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

private extension AuditDetailView {
    var headerSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            HStack(spacing: BovedaSpacing.small) {
                BovedaBadge(snapshot.actionBadgeLabel, tone: actionTone, isMonospace: true)
                BovedaBadge(event.outcome, tone: outcomeTone, isMonospace: true)
            }

            Text(snapshot.resourceTitle)
                .font(BovedaTypography.monoTitle)
                .foregroundStyle(BovedaColors.textPrimary)
                .textSelection(.enabled)
        }
    }

    var whenAndWhereSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("When and where")
            BovedaCard(padding: BovedaSpacing.medium) {
                VStack(spacing: 0) {
                    BovedaKeyValueRow(
                        label: "Timestamp",
                        value: snapshot.formattedTimestamp,
                        isMonospace: true,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "Action",
                        value: event.action,
                        isMonospace: true,
                        showsDivider: true
                    )
                    if let project = event.project, !project.isEmpty {
                        BovedaKeyValueRow(
                            label: "Project",
                            value: project,
                            isMonospace: true,
                            showsDivider: true
                        )
                    }
                    if let environment = event.environment, !environment.isEmpty {
                        BovedaKeyValueRow(
                            label: "Environment",
                            value: environment,
                            isMonospace: true,
                            showsDivider: true
                        )
                    }
                    if let path = event.path, !path.isEmpty {
                        BovedaKeyValueRow(
                            label: "Path",
                            value: path,
                            isMonospace: true,
                            showsDivider: true
                        )
                    }
                    if let secretName = event.secretName, !secretName.isEmpty {
                        BovedaKeyValueRow(
                            label: "Secret",
                            value: secretName,
                            isMonospace: true,
                            showsDivider: true
                        )
                    }
                    BovedaKeyValueRow(
                        label: "Listener",
                        value: event.listener,
                        isMonospace: true,
                        showsDivider: false
                    )
                }
            }
        }
    }

    var whoSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Who")
            BovedaCard(padding: BovedaSpacing.medium) {
                VStack(spacing: 0) {
                    BovedaKeyValueRow(
                        label: "Identity",
                        value: event.actorName ?? event.actorID ?? "—",
                        isMonospace: true,
                        showsDivider: true
                    )
                    if let actorID = event.actorID, !actorID.isEmpty, actorID != event.actorName {
                        BovedaKeyValueRow(
                            label: "Actor ID",
                            value: actorID,
                            isMonospace: true,
                            showsDivider: true
                        )
                    }
                    BovedaKeyValueRow(
                        label: "Auth type",
                        value: event.authMethod ?? "—",
                        isMonospace: true,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "Source IP",
                        value: event.sourceIP ?? "—",
                        isMonospace: true,
                        showsDivider: true
                    )
                    BovedaKeyValueRow(
                        label: "Request ID",
                        value: event.requestID ?? "—",
                        isMonospace: true,
                        showsDivider: false
                    )
                }
            }
        }
    }

    var resultSection: some View {
        VStack(alignment: .leading, spacing: BovedaSpacing.small) {
            BovedaSectionHeader("Result")
            BovedaCard(padding: BovedaSpacing.medium) {
                VStack(spacing: 0) {
                    BovedaKeyValueRow(
                        label: "Outcome",
                        value: event.outcome,
                        isMonospace: true,
                        valueColor: event.outcome.lowercased() == "allowed"
                            ? BovedaColors.success
                            : BovedaColors.danger,
                        showsDivider: hasAdditionalResultRows
                    )
                    if let versionChange = snapshot.versionChange {
                        BovedaKeyValueRow(
                            label: "Version",
                            value: versionChange,
                            isMonospace: true,
                            showsDivider: snapshot.byteLength != nil || snapshot.sha256Digest != nil
                                || event.errorCode != nil || event.detail != nil
                        )
                    }
                    if let byteLength = snapshot.byteLength {
                        BovedaKeyValueRow(
                            label: "Byte length",
                            value: byteLength,
                            isMonospace: true,
                            showsDivider: snapshot.sha256Digest != nil || event.errorCode != nil
                                || event.detail != nil
                        )
                    }
                    if let sha256Digest = snapshot.sha256Digest {
                        BovedaKeyValueRow(
                            label: "SHA256",
                            value: sha256Digest,
                            isMonospace: true,
                            showsDivider: event.errorCode != nil || event.detail != nil
                        )
                    }
                    if let errorCode = event.errorCode, !errorCode.isEmpty {
                        BovedaKeyValueRow(
                            label: "Error code",
                            value: errorCode,
                            isMonospace: true,
                            valueColor: BovedaColors.danger,
                            showsDivider: event.detail != nil
                        )
                    }
                    if let detail = event.detail, !detail.isEmpty {
                        BovedaKeyValueRow(
                            label: "Metadata",
                            value: detail,
                            isMonospace: true,
                            showsDivider: false
                        )
                    }
                }
            }
        }
    }

    var hasAdditionalResultRows: Bool {
        snapshot.versionChange != nil
            || snapshot.byteLength != nil
            || snapshot.sha256Digest != nil
            || (event.errorCode?.isEmpty == false)
            || (event.detail?.isEmpty == false)
    }

    var sanitizationBanner: some View {
        HStack(alignment: .top, spacing: BovedaSpacing.medium) {
            Image(systemName: "checkmark.shield")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(BovedaColors.success)
                .padding(.top, 1)

            Text(
                "Audit records carry metadata, digests, and byte lengths only — never secret values. "
                    + "Sanitization happens server-side before events enter the ring buffer."
            )
            .font(BovedaTypography.caption)
            .foregroundStyle(BovedaColors.success.opacity(0.9))
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(BovedaSpacing.medium)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(BovedaColors.success.opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .strokeBorder(BovedaColors.success.opacity(0.24), lineWidth: 1)
        )
    }
}

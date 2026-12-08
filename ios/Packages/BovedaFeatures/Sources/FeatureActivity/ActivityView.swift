// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

/// Activity tab listing secret-free audit events grouped by calendar day with multi-field filters.
public struct ActivityView: View {
    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    @State private var viewModel: ActivityViewModel
    @State private var isPresentingFilters = false

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
        self._viewModel = State(
            initialValue: ActivityViewModel(dependencies: dependencies, appContext: appContext)
        )
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                headerRow

                if !viewModel.activeFilterChips.isEmpty {
                    activeChipsRow
                }

                if viewModel.isOffline || appContext.isOffline {
                    OfflineReadOnlyBanner(
                        showsWriteRefusalNote: false,
                        onRetry: {
                            Task { await viewModel.loadEvents() }
                        }
                    )
                }

                if let reason = viewModel.policyDeniedReason {
                    PolicyDeniedBanner(
                        reason: reason,
                        title: "Audit access denied",
                        actionSummary: "GET /v1/admin/audit"
                    )
                }

                if let errorMessage = viewModel.errorMessage {
                    BovedaBanner(
                        tone: .danger,
                        title: "Unable to load audit log",
                        detail: errorMessage,
                        actionTitle: "Retry",
                        action: {
                            Task { await viewModel.loadEvents() }
                        }
                    )
                }

                contentSection

                sanitizationFootnote
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Activity")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.large)
        #endif
        .refreshable {
            await viewModel.loadEvents()
        }
        .task {
            await viewModel.loadEvents()
        }
        .sheet(isPresented: $isPresentingFilters) {
            ActivityFilterSheet(viewModel: viewModel, appContext: appContext)
        }
    }

    private var headerRow: some View {
        HStack {
            Text("Audit log")
                .font(BovedaTypography.subheadline)
                .foregroundStyle(BovedaColors.textSecondary)

            Spacer()

            Button {
                isPresentingFilters = true
            } label: {
                HStack(spacing: BovedaSpacing.xSmall) {
                    Image(systemName: "line.3.horizontal.decrease")
                        .font(.caption.weight(.semibold))
                    Text(filterButtonTitle)
                        .font(BovedaTypography.caption.weight(.semibold))
                }
                .foregroundStyle(BovedaColors.accent)
                .padding(.horizontal, 12)
                .frame(minHeight: 32)
                .background(
                    Capsule(style: .continuous)
                        .fill(BovedaColors.accent.opacity(0.14))
                )
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(BovedaColors.accent.opacity(0.35), lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Filter audit events")
        }
    }

    private var filterButtonTitle: String {
        let count = viewModel.activeFilterCount
        if count == 0 {
            return "Filter"
        }
        return count == 1 ? "1 filter" : "\(count) filters"
    }

    private var activeChipsRow: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: BovedaSpacing.xSmall) {
                ForEach(viewModel.activeFilterChips) { chip in
                    Button {
                        Task { await viewModel.clearFilter(id: chip.id) }
                    } label: {
                        HStack(spacing: BovedaSpacing.xSmall) {
                            Text(chip.label)
                                .font(BovedaTypography.monoCaption)
                                .foregroundStyle(BovedaColors.textPrimary)
                            Image(systemName: "xmark")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(BovedaColors.textTertiary)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(
                            RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                                .fill(BovedaColors.surfaceElevated)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: BovedaRadius.small, style: .continuous)
                                .strokeBorder(BovedaColors.hairline, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    @ViewBuilder
    private var contentSection: some View {
        if viewModel.isLoading && viewModel.events.isEmpty {
            BovedaLoadingView("Loading audit events…")
        } else if viewModel.dayGroups.isEmpty && viewModel.policyDeniedReason == nil {
            BovedaEmptyStateView(
                systemImage: "clock.arrow.circlepath",
                title: "No matching audit events",
                message: viewModel.activeFilterCount > 0
                    ? "Try clearing one or more filters to widen the audit window."
                    : "Audit activity recorded by the server will appear here.",
                actionTitle: viewModel.activeFilterCount > 0 ? "Clear filters" : nil,
                action: viewModel.activeFilterCount > 0
                    ? { Task { await viewModel.resetFilters() } }
                    : nil
            )
        } else {
            LazyVStack(alignment: .leading, spacing: BovedaSpacing.large) {
                ForEach(viewModel.dayGroups) { group in
                    VStack(alignment: .leading, spacing: BovedaSpacing.small) {
                        BovedaSectionHeader(group.title)

                        VStack(spacing: BovedaSpacing.xSmall) {
                            ForEach(group.events) { event in
                                NavigationLink {
                                    AuditDetailView(
                                        event: event,
                                        onCopyJSON: {
                                            await viewModel.copyEventJSON(event)
                                        }
                                    )
                                } label: {
                                    ActivityEventRow(event: event)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
            }
        }
    }

    private var sanitizationFootnote: some View {
        HStack(alignment: .top, spacing: BovedaSpacing.small) {
            Image(systemName: "info.circle")
                .font(.caption)
                .foregroundStyle(BovedaColors.textTertiary)
                .padding(.top, 2)

            Text("Events are sanitized server-side. No secret value ever appears in the audit log.")
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textTertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(BovedaSpacing.medium)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(BovedaColors.surfaceSubtle)
        )
    }
}

private struct ActivityEventRow: View {
    let event: AuditEvent

    private var snapshot: AuditEventDetailSnapshot {
        AuditEventDetailSnapshot(event: event)
    }

    private var actionTone: BovedaBadge.Tone {
        if event.outcome.lowercased() == "denied" {
            return .danger
        }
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

    var body: some View {
        HStack(spacing: BovedaSpacing.medium) {
            BovedaBadge(snapshot.actionBadgeLabel, tone: actionTone, isMonospace: true)

            VStack(alignment: .leading, spacing: 3) {
                Text(snapshot.resourceTitle)
                    .font(BovedaTypography.monoSubheadline)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .lineLimit(1)

                HStack(spacing: BovedaSpacing.xSmall) {
                    Text(event.actorName ?? event.actorID ?? "unknown")
                        .font(BovedaTypography.caption)
                        .foregroundStyle(BovedaColors.textSecondary)
                        .lineLimit(1)

                    if event.outcome.lowercased() != "allowed" {
                        Text("· \(event.outcome)")
                            .font(BovedaTypography.monoCaption)
                            .foregroundStyle(BovedaColors.danger)
                    }
                }
            }

            Spacer(minLength: BovedaSpacing.xSmall)

            Text(event.timestamp.formatted(date: .omitted, time: .shortened))
                .font(BovedaTypography.monoCaption)
                .foregroundStyle(BovedaColors.textTertiary)
        }
        .padding(.horizontal, BovedaSpacing.medium)
        .padding(.vertical, BovedaSpacing.medium)
        .background(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .fill(BovedaColors.surface)
        )
        .overlay(
            RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                .strokeBorder(BovedaColors.hairline, lineWidth: 1)
        )
    }
}

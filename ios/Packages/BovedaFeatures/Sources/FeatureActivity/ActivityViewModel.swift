// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation

/// View model backing `ActivityView` for querying, filtering, and grouping audit events.
@Observable
public final class ActivityViewModel {
    public static let commonActions: [String] = [
        "secret.read",
        "secret.put",
        "secret.write",
        "secret.delete",
        "secret.rollback",
        "folder.create",
        "folder.delete",
        "auth.login",
        "auth.revoke",
        "admin.project.create",
        "admin.project.delete",
        "admin.identity.create",
    ]

    private let dependencies: BovedaDependencies
    private let appContext: AppContext
    private let calendar: Calendar
    private let nowProvider: () -> Date

    public var identityFilter: String = ""
    public var actionFilter: String = ""
    public var projectFilter: String = ""
    public var environmentFilter: String = ""
    public var outcomeFilter: String = ""
    public var timeRange: ActivityTimeRange = .all
    public var customSince: Date?
    public var customUntil: Date?
    public var limit: Int = 200

    public private(set) var events: [AuditEvent] = []
    public private(set) var dayGroups: [ActivityDayGroup] = []
    public private(set) var isLoading = false
    public private(set) var policyDeniedReason: String?
    public private(set) var isOffline = false
    public private(set) var errorMessage: String?

    public init(
        dependencies: BovedaDependencies,
        appContext: AppContext,
        calendar: Calendar = .current,
        nowProvider: @escaping () -> Date = { Date() }
    ) {
        self.dependencies = dependencies
        self.appContext = appContext
        self.calendar = calendar
        self.nowProvider = nowProvider
    }

    public var activeFilterChips: [ActivityFilterChip] {
        var chips: [ActivityFilterChip] = []
        let trimmedIdentity = identityFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedIdentity.isEmpty {
            chips.append(ActivityFilterChip(id: "identity", label: "identity: \(trimmedIdentity)"))
        }
        let trimmedAction = actionFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedAction.isEmpty {
            chips.append(ActivityFilterChip(id: "action", label: "action: \(trimmedAction)"))
        }
        let trimmedProject = projectFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedProject.isEmpty {
            chips.append(ActivityFilterChip(id: "project", label: "project: \(trimmedProject)"))
        }
        let trimmedEnvironment = environmentFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedEnvironment.isEmpty {
            chips.append(ActivityFilterChip(id: "environment", label: "env: \(trimmedEnvironment)"))
        }
        let trimmedOutcome = outcomeFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedOutcome.isEmpty {
            chips.append(ActivityFilterChip(id: "outcome", label: "outcome: \(trimmedOutcome)"))
        }
        if timeRange != .all {
            chips.append(ActivityFilterChip(id: "timeRange", label: "range: \(timeRange.label)"))
        }
        return chips
    }

    public var activeFilterCount: Int {
        activeFilterChips.count
    }

    public func buildQuery(referenceDate: Date? = nil) -> AuditQuery {
        let now = referenceDate ?? nowProvider()
        let bounds = timeRange.dateBounds(
            referenceDate: now,
            customSince: customSince,
            customUntil: customUntil
        )

        let trimmedIdentity = identityFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedProject = projectFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedAction = actionFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedOutcome = outcomeFilter.trimmingCharacters(in: .whitespacesAndNewlines)

        return AuditQuery(
            actor: trimmedIdentity.isEmpty ? nil : trimmedIdentity,
            project: trimmedProject.isEmpty ? nil : trimmedProject,
            action: trimmedAction.isEmpty ? nil : trimmedAction,
            outcome: trimmedOutcome.isEmpty ? nil : trimmedOutcome,
            since: bounds.since,
            until: bounds.until,
            limit: limit > 0 ? limit : nil
        )
    }

    public func loadEvents() async {
        isLoading = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isLoading = false }

        let now = nowProvider()
        let query = buildQuery(referenceDate: now)

        do {
            let fetched = try await dependencies.audit.queryAudit(query)
            let trimmedEnvironment = environmentFilter.trimmingCharacters(in: .whitespacesAndNewlines)
            let filtered: [AuditEvent]
            if trimmedEnvironment.isEmpty {
                filtered = fetched
            } else {
                filtered = fetched.filter { $0.environment == trimmedEnvironment }
            }
            events = filtered.sorted { $0.timestamp > $1.timestamp }
            dayGroups = Self.groupEventsByDay(events, calendar: calendar, referenceDate: now)
            isOffline = false
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func clearFilter(id: String) async {
        switch id {
        case "identity":
            identityFilter = ""
        case "action":
            actionFilter = ""
        case "project":
            projectFilter = ""
        case "environment":
            environmentFilter = ""
        case "outcome":
            outcomeFilter = ""
        case "timeRange":
            timeRange = .all
            customSince = nil
            customUntil = nil
        default:
            break
        }
        await loadEvents()
    }

    public func resetFilters() async {
        identityFilter = ""
        actionFilter = ""
        projectFilter = ""
        environmentFilter = ""
        outcomeFilter = ""
        timeRange = .all
        customSince = nil
        customUntil = nil
        await loadEvents()
    }

    public func copyEventJSON(_ event: AuditEvent) async {
        let snapshot = AuditEventDetailSnapshot(event: event)
        await dependencies.clipboard.copyText(snapshot.sanitizedJSON())
    }

    /// Groups events by calendar day with newest day first and newest event first within each day.
    public static func groupEventsByDay(
        _ events: [AuditEvent],
        calendar: Calendar = .current,
        referenceDate: Date = Date()
    ) -> [ActivityDayGroup] {
        var buckets: [Date: [AuditEvent]] = [:]
        for event in events {
            let dayStart = calendar.startOfDay(for: event.timestamp)
            buckets[dayStart, default: []].append(event)
        }

        let todayStart = calendar.startOfDay(for: referenceDate)
        let yesterdayStart = calendar.date(byAdding: .day, value: -1, to: todayStart)

        return buckets
            .keys
            .sorted(by: >)
            .map { dayStart in
                let sortedEvents = (buckets[dayStart] ?? []).sorted { $0.timestamp > $1.timestamp }
                let title: String
                if dayStart == todayStart {
                    title = "TODAY"
                } else if let yesterdayStart, dayStart == yesterdayStart {
                    title = "YESTERDAY"
                } else {
                    title = dayStart
                        .formatted(.dateTime.month(.abbreviated).day().year())
                        .uppercased()
                }
                return ActivityDayGroup(dayStart: dayStart, title: title, events: sortedEvents)
            }
    }

    private func handleError(_ error: BovedaError) {
        switch error {
        case .forbidden(let reason):
            policyDeniedReason = reason.isEmpty ? "Access was denied by vault policy." : reason
        case .networkUnavailable, .offlineReadOnly:
            isOffline = true
            appContext.isOffline = true
        case .credentialInvalidated(let reason):
            errorMessage = error.localizedDescription
            Task {
                await dependencies.onCredentialInvalidated(reason)
            }
        default:
            errorMessage = error.localizedDescription
        }
    }
}

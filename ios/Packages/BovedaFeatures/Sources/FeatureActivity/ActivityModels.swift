// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Preset and custom time windows for audit log queries.
public enum ActivityTimeRange: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable {
    case lastHour = "1h"
    case last24Hours = "24h"
    case last7Days = "7d"
    case last30Days = "30d"
    case all = "all"
    case custom = "custom"

    public var id: String {
        rawValue
    }

    public var label: String {
        switch self {
        case .lastHour:
            return "1h"
        case .last24Hours:
            return "24h"
        case .last7Days:
            return "7d"
        case .last30Days:
            return "30d"
        case .all:
            return "All"
        case .custom:
            return "Custom"
        }
    }

    /// Computes the `(since, until)` bounds relative to `referenceDate`.
    public func dateBounds(
        referenceDate: Date,
        customSince: Date?,
        customUntil: Date?
    ) -> (since: Date?, until: Date?) {
        switch self {
        case .lastHour:
            return (referenceDate.addingTimeInterval(-3_600), referenceDate)
        case .last24Hours:
            return (referenceDate.addingTimeInterval(-86_400), referenceDate)
        case .last7Days:
            return (referenceDate.addingTimeInterval(-7 * 86_400), referenceDate)
        case .last30Days:
            return (referenceDate.addingTimeInterval(-30 * 86_400), referenceDate)
        case .all:
            return (nil, nil)
        case .custom:
            return (customSince, customUntil)
        }
    }
}

/// Calendar-day grouping of audit events, sorted newest first.
public struct ActivityDayGroup: Identifiable, Sendable, Equatable {
    public let dayStart: Date
    public let title: String
    public let events: [AuditEvent]

    public var id: Date {
        dayStart
    }

    public init(dayStart: Date, title: String, events: [AuditEvent]) {
        self.dayStart = dayStart
        self.title = title
        self.events = events
    }
}

/// Active filter chip displayed below the Activity navigation header.
public struct ActivityFilterChip: Identifiable, Sendable, Equatable {
    public let id: String
    public let label: String

    public init(id: String, label: String) {
        self.id = id
        self.label = label
    }
}

/// Secret-free display projection of a single `AuditEvent` for `AuditDetailView`.
public struct AuditEventDetailSnapshot: Sendable, Equatable {
    public let event: AuditEvent
    public let actionBadgeLabel: String
    public let resourceTitle: String
    public let versionChange: String?
    public let byteLength: String?
    public let sha256Digest: String?
    public let formattedTimestamp: String

    public init(event: AuditEvent) {
        self.event = event
        self.actionBadgeLabel = Self.badgeLabel(for: event.action)
        self.resourceTitle = Self.buildResourceTitle(for: event)
        let parsed = Self.parseSafeDetailMetadata(event.detail)
        self.versionChange = parsed.versionChange
        self.byteLength = parsed.byteLength
        self.sha256Digest = parsed.sha256Digest
        self.formattedTimestamp = event.timestamp.formatted(.iso8601)
    }

    /// Serializes only the secret-free `AuditEvent` fields to formatted JSON.
    public func sanitizedJSON() -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(event),
              let json = String(data: data, encoding: .utf8)
        else {
            return "{}"
        }
        return json
    }

    public static func badgeLabel(for action: String) -> String {
        let lowered = action.lowercased()
        if lowered.contains("rollback") {
            return "ROLLBACK"
        }
        if lowered.contains("delete") || lowered.contains("revoke") {
            return "DELETE"
        }
        if lowered.contains("put") || lowered.contains("write") || lowered.contains("create")
            || lowered.contains("update") {
            return "WRITE"
        }
        if lowered.contains("read") || lowered.contains("get") || lowered.contains("list") {
            return "READ"
        }
        if lowered.contains("login") || lowered.contains("auth") {
            return "LOGIN"
        }
        return action.uppercased()
    }

    public static func buildResourceTitle(for event: AuditEvent) -> String {
        if let path = event.path, !path.isEmpty {
            if let secretName = event.secretName, !secretName.isEmpty {
                return path == "/" ? "/\(secretName)" : "\(path)/\(secretName)"
            }
            return path
        }
        if let secretName = event.secretName, !secretName.isEmpty {
            return secretName
        }
        if let project = event.project, !project.isEmpty {
            if let environment = event.environment, !environment.isEmpty {
                return "\(project) / \(environment)"
            }
            return project
        }
        if let authMethod = event.authMethod, !authMethod.isEmpty {
            return authMethod
        }
        return event.action
    }

    private struct ParsedSafeMetadata {
        let versionChange: String?
        let byteLength: String?
        let sha256Digest: String?
    }

    private static func parseSafeDetailMetadata(_ detail: String?) -> ParsedSafeMetadata {
        guard let detail, !detail.isEmpty else {
            return ParsedSafeMetadata(versionChange: nil, byteLength: nil, sha256Digest: nil)
        }

        var versionChange: String?
        var byteLength: String?
        var sha256Digest: String?

        let tokens = detail
            .replacingOccurrences(of: ",", with: " ")
            .split(whereSeparator: { $0.isWhitespace })
        for token in tokens {
            let parts = token.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            let value = String(parts[1])
            switch key {
            case "version", "ver":
                versionChange = value
            case "bytes", "byte_length", "size":
                byteLength = value
            case "sha256", "digest":
                sha256Digest = value
            default:
                break
            }
        }

        return ParsedSafeMetadata(
            versionChange: versionChange,
            byteLength: byteLength,
            sha256Digest: sha256Digest
        )
    }
}

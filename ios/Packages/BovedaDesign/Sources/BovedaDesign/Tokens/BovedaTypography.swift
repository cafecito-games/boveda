// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Typography scale enforcing the distinction between system sans prose/labels
/// and monospaced identifiers (secret names, paths, versions, digests, policy scopes).
public enum BovedaTypography {
    // MARK: - System Sans (Prose & Labels)

    public static let largeTitle: Font = .system(.largeTitle, design: .default, weight: .bold)
    public static let title: Font = .system(.title2, design: .default, weight: .bold)
    public static let headline: Font = .system(.headline, design: .default, weight: .semibold)
    public static let body: Font = .system(.body, design: .default, weight: .regular)
    public static let bodyStrong: Font = .system(.body, design: .default, weight: .semibold)
    public static let subheadline: Font = .system(.subheadline, design: .default, weight: .regular)
    public static let subheadlineStrong: Font = .system(.subheadline, design: .default, weight: .semibold)
    public static let caption: Font = .system(.caption, design: .default, weight: .regular)
    public static let sectionHeader: Font = .system(.caption2, design: .default, weight: .semibold)

    // MARK: - Monospace (Secret Names, Paths, Versions, Digests, Policy Scopes)

    public static let monoTitle: Font = .system(.title2, design: .monospaced, weight: .bold)
    public static let monoBody: Font = .system(.body, design: .monospaced, weight: .medium)
    public static let monoSubheadline: Font = .system(.subheadline, design: .monospaced, weight: .medium)
    public static let monoCaption: Font = .system(.caption, design: .monospaced, weight: .medium)
    public static let monoBadge: Font = .system(.caption2, design: .monospaced, weight: .bold)
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Normalized slash-prefixed folder path within a Boveda project environment
/// (for example, `"/"` or `"/services/auth"`).
public struct SecretPath: Sendable, Equatable, Hashable, Comparable, Codable,
    CustomStringConvertible, ExpressibleByStringLiteral {
    /// Root folder path `"/"`.
    public static let root = SecretPath("/")

    /// Canonical slash-prefixed path string without a trailing slash (except `"/"`).
    public let rawValue: String

    /// Creates a normalized `SecretPath` from a raw string.
    public init(_ rawValue: String) {
        self.rawValue = Self.normalize(rawValue)
    }

    public init(stringLiteral value: String) {
        self.init(value)
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        self.init(raw)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    /// Returns `true` if this path is the root path `"/"`.
    public var isRoot: Bool {
        rawValue == "/"
    }

    /// Path segments excluding empty root components (empty array for `"/"`).
    public var components: [String] {
        guard !isRoot else {
            return []
        }
        return rawValue.split(separator: "/").map(String.init)
    }

    /// Final path segment, or `"/"` for the root path.
    public var lastComponent: String {
        components.last ?? "/"
    }

    /// Immediate parent folder path, or `nil` if this path is `"/"`.
    public var parent: SecretPath? {
        guard !isRoot else {
            return nil
        }
        let segments = components
        if segments.count <= 1 {
            return .root
        }
        return SecretPath("/" + segments.dropLast().joined(separator: "/"))
    }

    /// Returns a child path formed by appending `segment`.
    public func appending(_ segment: String) -> SecretPath {
        let cleaned = segment.trimmingCharacters(in: CharacterSet(charactersIn: "/ \t\r\n"))
        guard !cleaned.isEmpty else {
            return self
        }
        if isRoot {
            return SecretPath("/\(cleaned)")
        }
        return SecretPath("\(rawValue)/\(cleaned)")
    }

    public var description: String {
        rawValue
    }

    public static func < (lhs: SecretPath, rhs: SecretPath) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    private static func normalize(_ input: String) -> String {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return "/"
        }
        let segments = trimmed.split(separator: "/").filter { !$0.isEmpty }
        guard !segments.isEmpty else {
            return "/"
        }
        return "/" + segments.joined(separator: "/")
    }
}

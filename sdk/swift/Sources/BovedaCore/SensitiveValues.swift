// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Wire encoding format used by the Boveda API for secret payloads.
public enum SecretEncoding: String, Sendable, Equatable, Hashable, CaseIterable, Codable {
    case utf8
    case base64
}

/// Redacted, non-codable container for secret bytes.
///
/// `SecretValue` deliberately omits `Codable` and `Encodable`, redacts `description`,
/// `debugDescription`, and `customMirror`, and exposes raw contents only via scoped closures.
public struct SecretValue: Sendable, Equatable, CustomStringConvertible,
    CustomDebugStringConvertible, CustomReflectable {
    private let bytes: [UInt8]

    /// Creates a secret value from exact raw bytes.
    public init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    /// Creates a secret value from exact `Data`.
    public init(data: Data) {
        self.bytes = Array(data)
    }

    /// Creates a secret value from a UTF-8 string.
    public init(utf8 string: String) {
        self.bytes = Array(string.utf8)
    }

    /// Decodes a wire-encoded Boveda secret value back into exact raw bytes.
    ///
    /// Matches `sdk/go`'s `DecodeSecretBytes`: empty or `"utf8"` treats `wireValue` as UTF-8 bytes;
    /// `"base64"` decodes standard RFC 4648 base64 strictly.
    public init(wireValue: String, encoding: SecretEncoding?) throws {
        try self.init(wireValue: wireValue, encodingString: encoding?.rawValue)
    }

    /// Decodes a wire-encoded Boveda secret value from a raw encoding string.
    public init(wireValue: String, encodingString: String?) throws {
        switch encodingString ?? "" {
        case "", SecretEncoding.utf8.rawValue:
            self.bytes = Array(wireValue.utf8)
        case SecretEncoding.base64.rawValue:
            guard let decoded = Data(base64Encoded: wireValue) else {
                throw BovedaError.invalidInput(message: "Invalid base64 secret value.")
            }
            self.bytes = Array(decoded)
        case let unsupported:
            throw BovedaError.invalidInput(message: "Unsupported secret encoding: \(unsupported).")
        }
    }

    /// Exact byte length of the secret payload.
    public var byteCount: Int {
        bytes.count
    }

    /// Returns `true` when the raw bytes are strictly valid UTF-8.
    public var isUTF8: Bool {
        String(validating: bytes, as: UTF8.self) != nil
    }

    /// Wire encoding chosen for these bytes (`utf8` when strictly valid UTF-8, `base64` otherwise).
    public var preferredEncoding: SecretEncoding {
        isUTF8 ? .utf8 : .base64
    }

    /// Redacted textual description safe for logging and UI interpolation.
    public var description: String {
        "SecretValue(\(bytes.count) bytes, redacted)"
    }

    /// Redacted debug description safe for diagnostics.
    public var debugDescription: String {
        description
    }

    /// Redacted mirror preventing `dump(_:)` and `String(reflecting:)` from exposing raw bytes.
    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "byteCount": bytes.count,
                "redacted": true,
            ],
            displayStyle: .struct
        )
    }

    /// Encodes the raw bytes into Boveda's wire string and encoding pair.
    ///
    /// Matches `sdk/go`'s `EncodeSecretBytes` byte-for-byte: valid UTF-8 bytes are sent as UTF-8,
    /// arbitrary binary bytes as standard RFC 4648 base64.
    public func wireEncoded() -> (value: String, encoding: SecretEncoding) {
        if let validUTF8 = String(validating: bytes, as: UTF8.self) {
            return (validUTF8, .utf8)
        }
        return (Data(bytes).base64EncodedString(), .base64)
    }

    /// Provides scoped access to the decoded plaintext string.
    ///
    /// For valid UTF-8 payloads, the exact UTF-8 string is passed to `body`.
    /// For non-UTF-8 binary payloads, the standard base64 representation is passed;
    /// callers handling binary secrets should check `isUTF8` or use `withBytes(_:)`.
    public func withPlaintext<R>(_ body: (String) throws -> R) rethrows -> R {
        let plaintext = String(validating: bytes, as: UTF8.self)
            ?? Data(bytes).base64EncodedString()
        return try body(plaintext)
    }

    /// Provides scoped access to the exact UTF-8 string if the bytes are valid UTF-8, or `nil` for binary payloads.
    public func withUTF8Plaintext<R>(_ body: (String?) throws -> R) rethrows -> R {
        let plaintext = String(validating: bytes, as: UTF8.self)
        return try body(plaintext)
    }

    /// Provides scoped access to the exact raw bytes.
    public func withBytes<R>(_ body: ([UInt8]) throws -> R) rethrows -> R {
        try body(bytes)
    }

    /// Provides scoped access to the exact raw `Data`.
    public func withData<R>(_ body: (Data) throws -> R) rethrows -> R {
        try body(Data(bytes))
    }

    public static func == (lhs: SecretValue, rhs: SecretValue) -> Bool {
        guard lhs.bytes.count == rhs.bytes.count else {
            return false
        }
        var diff: UInt8 = 0
        for index in lhs.bytes.indices {
            diff |= lhs.bytes[index] ^ rhs.bytes[index]
        }
        return diff == 0
    }
}

/// Redacted, non-codable wrapper around a short-lived Boveda bearer access token.
public struct AccessToken: Sendable, Equatable, CustomStringConvertible,
    CustomDebugStringConvertible, CustomReflectable {
    private let rawValue: String

    /// Creates an access token wrapper from a raw bearer token string.
    public init(_ rawValue: String) {
        self.rawValue = rawValue
    }

    /// Returns `true` if the wrapped token is empty.
    public var isEmpty: Bool {
        rawValue.isEmpty
    }

    /// Redacted textual description safe for logging.
    public var description: String {
        "AccessToken(redacted)"
    }

    /// Redacted debug description safe for diagnostics.
    public var debugDescription: String {
        description
    }

    /// Redacted mirror preventing reflection from exposing the raw token.
    public var customMirror: Mirror {
        Mirror(
            self,
            children: ["redacted": true],
            displayStyle: .struct
        )
    }

    /// Provides scoped access to the raw token string.
    public func withRawValue<R>(_ body: (String) throws -> R) rethrows -> R {
        try body(rawValue)
    }

    public static func == (lhs: AccessToken, rhs: AccessToken) -> Bool {
        constantTimeEqual(Array(lhs.rawValue.utf8), Array(rhs.rawValue.utf8))
    }
}

/// Redacted, non-codable wrapper around a Universal Auth client secret.
public struct ClientSecret: Sendable, Equatable, CustomStringConvertible,
    CustomDebugStringConvertible, CustomReflectable {
    private let rawValue: String

    /// Creates a client secret wrapper from a raw client secret string.
    public init(_ rawValue: String) {
        self.rawValue = rawValue
    }

    /// Returns `true` if the wrapped client secret is empty.
    public var isEmpty: Bool {
        rawValue.isEmpty
    }

    /// Redacted textual description safe for logging.
    public var description: String {
        "ClientSecret(redacted)"
    }

    /// Redacted debug description safe for diagnostics.
    public var debugDescription: String {
        description
    }

    /// Redacted mirror preventing reflection from exposing the raw client secret.
    public var customMirror: Mirror {
        Mirror(
            self,
            children: ["redacted": true],
            displayStyle: .struct
        )
    }

    /// Provides scoped access to the raw client secret string.
    public func withRawValue<R>(_ body: (String) throws -> R) rethrows -> R {
        try body(rawValue)
    }

    public static func == (lhs: ClientSecret, rhs: ClientSecret) -> Bool {
        constantTimeEqual(Array(lhs.rawValue.utf8), Array(rhs.rawValue.utf8))
    }
}

private func constantTimeEqual(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
    guard lhs.count == rhs.count else {
        return false
    }
    var diff: UInt8 = 0
    for index in lhs.indices {
        diff |= lhs[index] ^ rhs[index]
    }
    return diff == 0
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Value-free metadata projection of a secret stored in Boveda.
///
/// Safe to cache and display without revealing secret bytes.
public struct SecretMetadata: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let project: String
    public let environment: String
    public let path: SecretPath
    public let name: String
    public let version: Int
    public let contentType: String?
    public let notes: String?
    public let byteLength: Int
    public let sha256: String
    public let createdAt: Date
    public let updatedAt: Date
    public let createdBy: String
    public let updatedBy: String

    public var id: String {
        let prefix = path.isRoot ? "" : path.rawValue
        return "\(project)/\(environment)\(prefix)/\(name)"
    }

    public init(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        version: Int,
        contentType: String? = nil,
        notes: String? = nil,
        byteLength: Int,
        sha256: String,
        createdAt: Date,
        updatedAt: Date,
        createdBy: String,
        updatedBy: String
    ) {
        self.project = project
        self.environment = environment
        self.path = path
        self.name = name
        self.version = version
        self.contentType = contentType
        self.notes = notes
        self.byteLength = byteLength
        self.sha256 = sha256
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.createdBy = createdBy
        self.updatedBy = updatedBy
    }
}

/// Secret metadata paired with an optional redacted `SecretValue`.
///
/// Deliberately non-codable so decrypted values cannot be accidentally serialized.
public struct SecretRecord: Identifiable, Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public let metadata: SecretMetadata
    public let value: SecretValue?
    public let encoding: SecretEncoding?

    public var id: String {
        metadata.id
    }

    public var hasValue: Bool {
        value != nil
    }

    public var description: String {
        let valueSummary = value.map { $0.description } ?? "none"
        return "SecretRecord(\(metadata.id) v\(metadata.version), value: \(valueSummary))"
    }

    public var debugDescription: String {
        description
    }

    public init(
        metadata: SecretMetadata,
        value: SecretValue? = nil,
        encoding: SecretEncoding? = nil
    ) {
        self.metadata = metadata
        self.value = value
        self.encoding = encoding
    }
}

/// Historical version of a secret, optionally carrying a redacted `SecretValue`.
///
/// Deliberately non-codable so historical decrypted values cannot be serialized.
public struct SecretVersion: Identifiable, Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public let version: Int
    public let contentType: String?
    public let notes: String?
    public let byteLength: Int
    public let sha256: String
    public let createdAt: Date
    public let createdBy: String
    public let value: SecretValue?
    public let encoding: SecretEncoding?

    public var id: Int {
        version
    }

    public var description: String {
        let valueSummary = value.map { $0.description } ?? "none"
        return "SecretVersion(v\(version), \(byteLength) bytes, value: \(valueSummary))"
    }

    public var debugDescription: String {
        description
    }

    public init(
        version: Int,
        contentType: String? = nil,
        notes: String? = nil,
        byteLength: Int,
        sha256: String,
        createdAt: Date,
        createdBy: String,
        value: SecretValue? = nil,
        encoding: SecretEncoding? = nil
    ) {
        self.version = version
        self.contentType = contentType
        self.notes = notes
        self.byteLength = byteLength
        self.sha256 = sha256
        self.createdAt = createdAt
        self.createdBy = createdBy
        self.value = value
        self.encoding = encoding
    }
}

/// Version history listing for a single secret.
public struct SecretVersionList: Sendable, Equatable {
    public let project: String
    public let environment: String
    public let path: SecretPath
    public let name: String
    public let currentVersion: Int
    public let versions: [SecretVersion]

    public init(
        project: String,
        environment: String,
        path: SecretPath,
        name: String,
        currentVersion: Int,
        versions: [SecretVersion]
    ) {
        self.project = project
        self.environment = environment
        self.path = path
        self.name = name
        self.currentVersion = currentVersion
        self.versions = versions
    }
}

/// Input payload for creating or updating a secret with exact bytes and optional optimistic concurrency check.
public struct PutSecretInput: Sendable, Equatable {
    public let path: SecretPath
    public let value: SecretValue
    public let contentType: String?
    public let notes: String?
    public let expectedVersion: Int?
    public let createFolders: Bool

    public init(
        path: SecretPath = .root,
        value: SecretValue,
        contentType: String? = nil,
        notes: String? = nil,
        expectedVersion: Int? = nil,
        createFolders: Bool = false
    ) {
        self.path = path
        self.value = value
        self.contentType = contentType
        self.notes = notes
        self.expectedVersion = expectedVersion
        self.createFolders = createFolders
    }
}

/// Input payload for rolling a secret back to a prior version number.
public struct RollbackSecretInput: Sendable, Equatable {
    public let path: SecretPath
    public let targetVersion: Int
    public let notes: String?

    public init(
        path: SecretPath = .root,
        targetVersion: Int,
        notes: String? = nil
    ) {
        self.path = path
        self.targetVersion = targetVersion
        self.notes = notes
    }
}

/// Folder within a project environment along with its direct secret count.
public struct Folder: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let path: SecretPath
    public let secretCount: Int

    public var id: String {
        path.rawValue
    }

    public init(path: SecretPath, secretCount: Int) {
        self.path = path
        self.secretCount = secretCount
    }
}

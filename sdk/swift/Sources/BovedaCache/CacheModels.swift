// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import SwiftData

/// SwiftData cached projection of a Boveda `Project`.
///
/// Holds non-sensitive project metadata only. Never stores keys, tokens, or secret bytes.
@Model
public final class CachedProject {
    public var profileID: UUID
    public var slug: String
    public var name: String
    public var displayName: String?
    public var projectDescription: String?
    public var createdAt: Date
    public var updatedAt: Date
    public var syncedAt: Date

    @Relationship(deleteRule: .cascade, inverse: \CachedEnvironment.project)
    public var environments: [CachedEnvironment]

    public init(
        profileID: UUID,
        slug: String,
        name: String,
        displayName: String? = nil,
        projectDescription: String? = nil,
        createdAt: Date,
        updatedAt: Date,
        syncedAt: Date,
        environments: [CachedEnvironment] = []
    ) {
        self.profileID = profileID
        self.slug = slug
        self.name = name
        self.displayName = displayName
        self.projectDescription = projectDescription
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.syncedAt = syncedAt
        self.environments = environments
    }

    internal func toDomain() -> Project {
        let sortedEnvironments = environments
            .sorted { lhs, rhs in
                if lhs.sortOrder != rhs.sortOrder {
                    return lhs.sortOrder < rhs.sortOrder
                }
                return lhs.slug < rhs.slug
            }
            .map { $0.toDomain() }

        return Project(
            slug: slug,
            displayName: displayName,
            description: projectDescription,
            environments: sortedEnvironments,
            createdAt: createdAt,
            updatedAt: updatedAt
        )
    }
}

/// SwiftData cached projection of a `ProjectEnvironment`.
///
/// Holds non-sensitive environment metadata and normalized folder paths only.
@Model
public final class CachedEnvironment {
    public var profileID: UUID
    public var projectSlug: String
    public var slug: String
    public var name: String
    public var environmentDescription: String?
    public var folderPathsText: String
    public var sortOrder: Int
    public var createdAt: Date
    public var project: CachedProject?

    public init(
        profileID: UUID,
        projectSlug: String,
        slug: String,
        name: String,
        environmentDescription: String? = nil,
        folderPathsText: String = "/",
        sortOrder: Int,
        createdAt: Date,
        project: CachedProject? = nil
    ) {
        self.profileID = profileID
        self.projectSlug = projectSlug
        self.slug = slug
        self.name = name
        self.environmentDescription = environmentDescription
        self.folderPathsText = folderPathsText
        self.sortOrder = sortOrder
        self.createdAt = createdAt
        self.project = project
    }

    internal static func encodeFolderPaths(_ paths: [SecretPath]) -> String {
        guard !paths.isEmpty else {
            return "/"
        }
        return paths.map(\.rawValue).joined(separator: "\n")
    }

    internal static func decodeFolderPaths(_ text: String) -> [SecretPath] {
        let lines = text.split(separator: "\n").map { SecretPath(String($0)) }
        return lines.isEmpty ? [.root] : lines
    }

    internal func toDomain() -> ProjectEnvironment {
        ProjectEnvironment(
            slug: slug,
            description: environmentDescription,
            folders: Self.decodeFolderPaths(folderPathsText),
            createdAt: createdAt
        )
    }
}

/// SwiftData cached projection of a Boveda `Folder`.
///
/// Stores folder path and direct count only.
@Model
public final class CachedFolder {
    public var profileID: UUID
    public var projectSlug: String
    public var environmentSlug: String
    public var path: String
    public var name: String
    public var secretCount: Int
    public var createdAt: Date
    public var syncedAt: Date

    public init(
        profileID: UUID,
        projectSlug: String,
        environmentSlug: String,
        path: String,
        name: String,
        secretCount: Int,
        createdAt: Date,
        syncedAt: Date
    ) {
        self.profileID = profileID
        self.projectSlug = projectSlug
        self.environmentSlug = environmentSlug
        self.path = path
        self.name = name
        self.secretCount = secretCount
        self.createdAt = createdAt
        self.syncedAt = syncedAt
    }

    internal func toDomain() -> Folder {
        Folder(path: SecretPath(path), secretCount: secretCount)
    }
}

/// SwiftData cached projection of `SecretMetadata`.
///
/// Deliberately contains ZERO properties capable of storing secret values, plaintext, ciphertext,
/// raw bytes, tokens, or payloads.
@Model
public final class CachedSecretMetadata {
    public var profileID: UUID
    public var projectSlug: String
    public var environmentSlug: String
    public var path: String
    public var name: String
    public var version: Int
    public var contentType: String?
    public var notes: String?
    public var byteLength: Int
    public var sha256: String
    public var createdAt: Date
    public var updatedAt: Date
    public var createdBy: String
    public var updatedBy: String
    public var syncedAt: Date

    public init(
        profileID: UUID,
        projectSlug: String,
        environmentSlug: String,
        path: String,
        name: String,
        version: Int,
        contentType: String? = nil,
        notes: String? = nil,
        byteLength: Int,
        sha256: String,
        createdAt: Date,
        updatedAt: Date,
        createdBy: String,
        updatedBy: String,
        syncedAt: Date
    ) {
        self.profileID = profileID
        self.projectSlug = projectSlug
        self.environmentSlug = environmentSlug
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
        self.syncedAt = syncedAt
    }

    internal func toDomain() -> SecretMetadata {
        SecretMetadata(
            project: projectSlug,
            environment: environmentSlug,
            path: SecretPath(path),
            name: name,
            version: version,
            contentType: contentType,
            notes: notes,
            byteLength: byteLength,
            sha256: sha256,
            createdAt: createdAt,
            updatedAt: updatedAt,
            createdBy: createdBy,
            updatedBy: updatedBy
        )
    }
}

/// Records that an exact cache scope was synchronized, including valid zero-row responses.
///
/// This contains only lookup coordinates and freshness metadata. It never stores secret values.
@Model
public final class CachedScopeState {
    public var profileID: UUID
    public var projectSlug: String
    public var environmentSlug: String
    public var path: String
    public var recursive: Bool
    public var contentKind: String
    public var syncedAt: Date

    public init(
        profileID: UUID,
        projectSlug: String,
        environmentSlug: String,
        path: String,
        recursive: Bool,
        contentKind: String,
        syncedAt: Date
    ) {
        self.profileID = profileID
        self.projectSlug = projectSlug
        self.environmentSlug = environmentSlug
        self.path = path
        self.recursive = recursive
        self.contentKind = contentKind
        self.syncedAt = syncedAt
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Deployment tier inside a Boveda project.
public struct ProjectEnvironment: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let slug: String
    public let description: String?
    public let folders: [SecretPath]
    public let createdAt: Date

    public var id: String {
        slug
    }

    public init(
        slug: String,
        description: String? = nil,
        folders: [SecretPath] = [.root],
        createdAt: Date
    ) {
        self.slug = slug
        self.description = description
        self.folders = folders
        self.createdAt = createdAt
    }
}

/// Isolated vault namespace with its own Data Encryption Key and environments.
public struct Project: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let slug: String
    public let displayName: String?
    public let description: String?
    public let environments: [ProjectEnvironment]
    public let createdAt: Date
    public let updatedAt: Date

    public var id: String {
        slug
    }

    public init(
        slug: String,
        displayName: String? = nil,
        description: String? = nil,
        environments: [ProjectEnvironment] = [],
        createdAt: Date,
        updatedAt: Date
    ) {
        self.slug = slug
        self.displayName = displayName
        self.description = description
        self.environments = environments
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

/// Input payload for creating a new project.
public struct CreateProjectInput: Sendable, Equatable, Hashable, Codable {
    public let slug: String
    public let displayName: String?
    public let description: String?
    public let environments: [String]

    public init(
        slug: String,
        displayName: String? = nil,
        description: String? = nil,
        environments: [String] = []
    ) {
        self.slug = slug
        self.displayName = displayName
        self.description = description
        self.environments = environments
    }
}

/// Input payload for updating mutable project display metadata.
public struct UpdateProjectInput: Sendable, Equatable, Hashable, Codable {
    public let displayName: String?
    public let description: String?

    public init(
        displayName: String? = nil,
        description: String? = nil
    ) {
        self.displayName = displayName
        self.description = description
    }
}

/// Input payload for creating a new environment inside a project.
public struct CreateEnvironmentInput: Sendable, Equatable, Hashable, Codable {
    public let slug: String
    public let description: String?

    public init(
        slug: String,
        description: String? = nil
    ) {
        self.slug = slug
        self.description = description
    }
}

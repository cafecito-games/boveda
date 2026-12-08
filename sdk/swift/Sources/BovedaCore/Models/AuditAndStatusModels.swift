// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Structured, secret-free audit log record emitted by the Boveda server.
public struct AuditEvent: Identifiable, Sendable, Equatable, Hashable, Codable {
    public let id: String
    public let timestamp: Date
    public let requestID: String?
    public let actorID: String?
    public let actorName: String?
    public let authMethod: String?
    public let listener: String
    public let sourceIP: String?
    public let action: String
    public let project: String?
    public let environment: String?
    public let path: String?
    public let secretName: String?
    public let outcome: String
    public let errorCode: String?
    public let detail: String?

    public init(
        id: String,
        timestamp: Date,
        requestID: String? = nil,
        actorID: String? = nil,
        actorName: String? = nil,
        authMethod: String? = nil,
        listener: String,
        sourceIP: String? = nil,
        action: String,
        project: String? = nil,
        environment: String? = nil,
        path: String? = nil,
        secretName: String? = nil,
        outcome: String,
        errorCode: String? = nil,
        detail: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.requestID = requestID
        self.actorID = actorID
        self.actorName = actorName
        self.authMethod = authMethod
        self.listener = listener
        self.sourceIP = sourceIP
        self.action = action
        self.project = project
        self.environment = environment
        self.path = path
        self.secretName = secretName
        self.outcome = outcome
        self.errorCode = errorCode
        self.detail = detail
    }
}

/// Filter criteria for querying buffered and archived Boveda audit events.
public struct AuditQuery: Sendable, Equatable, Hashable, Codable {
    public let actor: String?
    public let project: String?
    public let action: String?
    public let outcome: String?
    public let since: Date?
    public let until: Date?
    public let limit: Int?

    public init(
        actor: String? = nil,
        project: String? = nil,
        action: String? = nil,
        outcome: String? = nil,
        since: Date? = nil,
        until: Date? = nil,
        limit: Int? = nil
    ) {
        self.actor = actor
        self.project = project
        self.action = action
        self.outcome = outcome
        self.since = since
        self.until = until
        self.limit = limit
    }
}

/// Response from `/v1/healthz` and `/v1/readyz`.
public struct ServerHealth: Sendable, Equatable, Hashable, Codable {
    public let status: String
    public let listener: String
    public let version: String?

    public init(status: String, listener: String, version: String? = nil) {
        self.status = status
        self.listener = listener
        self.version = version
    }
}

/// Administrative vault status returned by `/v1/admin/status`.
public struct AdminStatus: Sendable, Equatable, Hashable, Codable {
    public let version: String
    public let storageDriver: String
    public let storageBucket: String?
    public let storagePrefix: String?
    public let activeKEKID: String
    public let publicURL: String?
    public let projectCount: Int
    public let environmentCount: Int
    public let secretCount: Int
    public let identityCount: Int
    public let auditBuffered: Int
    public let lastAuditFlushAt: Date?
    public let uptimeSeconds: Int64

    public init(
        version: String,
        storageDriver: String,
        storageBucket: String? = nil,
        storagePrefix: String? = nil,
        activeKEKID: String,
        publicURL: String? = nil,
        projectCount: Int,
        environmentCount: Int,
        secretCount: Int,
        identityCount: Int,
        auditBuffered: Int,
        lastAuditFlushAt: Date? = nil,
        uptimeSeconds: Int64
    ) {
        self.version = version
        self.storageDriver = storageDriver
        self.storageBucket = storageBucket
        self.storagePrefix = storagePrefix
        self.activeKEKID = activeKEKID
        self.publicURL = publicURL
        self.projectCount = projectCount
        self.environmentCount = environmentCount
        self.secretCount = secretCount
        self.identityCount = identityCount
        self.auditBuffered = auditBuffered
        self.lastAuditFlushAt = lastAuditFlushAt
        self.uptimeSeconds = uptimeSeconds
    }
}

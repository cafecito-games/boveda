// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// Thread-safe in-memory fake conforming to `AuditRepository`.
public actor InMemoryAuditRepository: AuditRepository {
    private var events: [AuditEvent]
    private var nextError: BovedaError?

    public init(initialEvents: [AuditEvent] = []) {
        self.events = initialEvents
    }

    public func append(_ event: AuditEvent) {
        events.append(event)
    }

    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    public func queryAudit(_ query: AuditQuery) async throws -> [AuditEvent] {
        if let error = nextError {
            nextError = nil
            throw error
        }
        var filtered = events.filter { event in
            if let actor = query.actor, !actor.isEmpty {
                let matchesID = event.actorID == actor
                let matchesName = event.actorName == actor
                if !matchesID && !matchesName {
                    return false
                }
            }
            if let project = query.project, !project.isEmpty, event.project != project {
                return false
            }
            if let action = query.action, !action.isEmpty, event.action != action {
                return false
            }
            if let outcome = query.outcome, !outcome.isEmpty, event.outcome != outcome {
                return false
            }
            if let since = query.since, event.timestamp < since {
                return false
            }
            if let until = query.until, event.timestamp > until {
                return false
            }
            return true
        }
        filtered.sort { $0.timestamp > $1.timestamp }
        if let limit = query.limit, limit >= 0 {
            return Array(filtered.prefix(limit))
        }
        return filtered
    }
}

/// Thread-safe in-memory fake conforming to `PolicyRepository`.
public actor InMemoryPolicyRepository: PolicyRepository {
    public var policyCheckResult: PolicyCheckResult
    public var oidcSimulateResult: OIDCSimulateResult
    public private(set) var lastPolicyRequest: PolicyCheckRequest?
    public private(set) var lastOIDCRequest: OIDCSimulateRequest?
    private var nextError: BovedaError?

    public init(
        policyCheckResult: PolicyCheckResult = PolicyCheckResult(
            allowed: true,
            reason: "allowed by policy rule"
        ),
        oidcSimulateResult: OIDCSimulateResult = OIDCSimulateResult(
            allowed: true,
            checks: []
        )
    ) {
        self.policyCheckResult = policyCheckResult
        self.oidcSimulateResult = oidcSimulateResult
    }

    public func setPolicyCheckResult(_ result: PolicyCheckResult) {
        self.policyCheckResult = result
    }

    public func setOIDCSimulateResult(_ result: OIDCSimulateResult) {
        self.oidcSimulateResult = result
    }

    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    public func checkPolicy(_ request: PolicyCheckRequest) async throws -> PolicyCheckResult {
        if let error = nextError {
            nextError = nil
            throw error
        }
        lastPolicyRequest = request
        return policyCheckResult
    }

    public func simulateOIDC(_ request: OIDCSimulateRequest) async throws -> OIDCSimulateResult {
        if let error = nextError {
            nextError = nil
            throw error
        }
        lastOIDCRequest = request
        return oidcSimulateResult
    }
}

/// Thread-safe in-memory fake conforming to `ServerStatusRepository`.
public actor InMemoryServerStatusRepository: ServerStatusRepository {
    public var healthzResponse: ServerHealth
    public var readyzResponse: ServerHealth
    public var adminStatusResponse: AdminStatus
    private var nextError: BovedaError?

    public init(
        healthzResponse: ServerHealth = ServerHealth(status: "ok", listener: "workload", version: "1.0.0-test"),
        readyzResponse: ServerHealth = ServerHealth(status: "ready", listener: "workload", version: "1.0.0-test"),
        adminStatusResponse: AdminStatus = AdminStatus(
            version: "1.0.0-test",
            storageDriver: "memory",
            activeKEKID: "kek-v1",
            projectCount: 1,
            environmentCount: 2,
            secretCount: 3,
            identityCount: 2,
            auditBuffered: 5,
            uptimeSeconds: 3600
        )
    ) {
        self.healthzResponse = healthzResponse
        self.readyzResponse = readyzResponse
        self.adminStatusResponse = adminStatusResponse
    }

    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    private func consumeNextError() throws {
        if let error = nextError {
            nextError = nil
            throw error
        }
    }

    public func healthz() async throws -> ServerHealth {
        try consumeNextError()
        return healthzResponse
    }

    public func readyz() async throws -> ServerHealth {
        try consumeNextError()
        return readyzResponse
    }

    public func adminStatus() async throws -> AdminStatus {
        try consumeNextError()
        return adminStatusResponse
    }
}

/// Thread-safe in-memory fake conforming to `BackupRepository` (`exportBackup()` only).
public actor InMemoryBackupRepository: BackupRepository {
    public var backupData: Data
    public private(set) var exportCount = 0
    private var nextError: BovedaError?

    public init(backupData: Data = Data("BOVEDA-ENCRYPTED-BACKUP-FIXTURE".utf8)) {
        self.backupData = backupData
    }

    public func setBackupData(_ data: Data) {
        self.backupData = data
    }

    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    public func exportBackup() async throws -> Data {
        if let error = nextError {
            nextError = nil
            throw error
        }
        exportCount += 1
        return backupData
    }
}

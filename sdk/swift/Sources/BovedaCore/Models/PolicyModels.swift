// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Policy rule evaluation effect.
public enum PolicyEffect: String, Sendable, Equatable, Hashable, CaseIterable, Codable {
    case allow
    case deny
}

/// Access control rule granting or denying actions across projects, environments, and path globs.
public struct PolicyRule: Sendable, Equatable, Hashable, Codable {
    public let effect: PolicyEffect
    public let projects: [String]
    public let environments: [String]
    public let paths: [String]
    public let actions: [String]

    public init(
        effect: PolicyEffect,
        projects: [String],
        environments: [String],
        paths: [String],
        actions: [String]
    ) {
        self.effect = effect
        self.projects = projects
        self.environments = environments
        self.paths = paths
        self.actions = actions
    }
}

/// Request to dry-run whether an identity is permitted to perform an action.
public struct PolicyCheckRequest: Sendable, Equatable, Hashable, Codable {
    public let identityID: String
    public let action: String
    public let project: String
    public let environment: String
    public let path: SecretPath
    public let listener: String?
    public let sourceIP: String?

    public init(
        identityID: String,
        action: String,
        project: String,
        environment: String,
        path: SecretPath,
        listener: String? = nil,
        sourceIP: String? = nil
    ) {
        self.identityID = identityID
        self.action = action
        self.project = project
        self.environment = environment
        self.path = path
        self.listener = listener
        self.sourceIP = sourceIP
    }
}

/// Matched or denying rule details produced by the policy evaluator.
public struct PolicyEvaluationTrace: Sendable, Equatable, Hashable, Codable {
    public let matchedRule: PolicyRule?
    public let deniedByRule: PolicyRule?

    public init(
        matchedRule: PolicyRule? = nil,
        deniedByRule: PolicyRule? = nil
    ) {
        self.matchedRule = matchedRule
        self.deniedByRule = deniedByRule
    }
}

/// Result of evaluating a policy check against the Boveda policy engine.
public struct PolicyCheckResult: Sendable, Equatable, Hashable, Codable {
    public let allowed: Bool
    public let reason: String
    public let trace: PolicyEvaluationTrace

    public var matchedRule: PolicyRule? {
        trace.matchedRule
    }

    public var deniedByRule: PolicyRule? {
        trace.deniedByRule
    }

    public init(
        allowed: Bool,
        reason: String,
        trace: PolicyEvaluationTrace = PolicyEvaluationTrace()
    ) {
        self.allowed = allowed
        self.reason = reason
        self.trace = trace
    }
}

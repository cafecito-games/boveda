// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import FeatureShared
import Foundation
import Observation

/// Key-value claim row edited in `OIDCSimulatorView`.
public struct OIDCClaimEntry: Identifiable, Sendable, Equatable {
    public let id: UUID
    public var key: String
    public var value: String

    public init(id: UUID = UUID(), key: String, value: String) {
        self.id = id
        self.key = key
        self.value = value
    }
}

/// View model backing both `PolicyCheckView` and `OIDCSimulatorView`.
@Observable
public final class PolicyToolsViewModel {
    public static let standardActions: [String] = ["list", "read", "write", "delete", "admin"]
    public static let listenerOptions: [String] = ["workload", "admin"]

    private let dependencies: BovedaDependencies
    private let appContext: AppContext

    // MARK: - Policy Check State

    public var identityID: String = ""
    public var action: String = "read"
    public var project: String = ""
    public var environment: String = ""
    public var pathText: String = "/"
    public var listener: String = "workload"
    public var sourceIP: String = ""
    public private(set) var policyResult: PolicyCheckResult?
    public private(set) var isCheckingPolicy = false

    // MARK: - OIDC Simulator State

    public var oidcIdentityID: String = ""
    public var oidcJWT: String = ""
    public var claimEntries: [OIDCClaimEntry] = [
        OIDCClaimEntry(key: "iss", value: "https://token.actions.githubusercontent.com"),
        OIDCClaimEntry(key: "aud", value: "https://boveda.example.ts.net"),
        OIDCClaimEntry(key: "repository", value: "cafecito-games/boveda"),
    ]
    public private(set) var oidcResult: OIDCSimulateResult?
    public private(set) var isSimulatingOIDC = false

    // MARK: - Shared State

    public private(set) var availableIdentities: [Identity] = []
    public private(set) var policyDeniedReason: String?
    public private(set) var isOffline = false
    public private(set) var errorMessage: String?

    public init(dependencies: BovedaDependencies, appContext: AppContext) {
        self.dependencies = dependencies
        self.appContext = appContext
        self.project = appContext.resolvedProjectSlug ?? ""
        self.environment = appContext.resolvedEnvironmentSlug ?? ""
    }

    public func loadOptions() async {
        if project.isEmpty, let slug = appContext.resolvedProjectSlug {
            project = slug
        }
        if environment.isEmpty, let env = appContext.resolvedEnvironmentSlug {
            environment = env
        }

        do {
            let loaded = try await dependencies.identities.listIdentities()
            availableIdentities = loaded
            if identityID.isEmpty, let first = loaded.first {
                identityID = first.id
            }
            if oidcIdentityID.isEmpty {
                oidcIdentityID = loaded.first(where: { $0.authType == .oidc })?.id
                    ?? loaded.first?.id
                    ?? ""
            }
            isOffline = false
        } catch let error as BovedaError {
            if error == .networkUnavailable || error == .offlineReadOnly {
                isOffline = true
            }
        } catch {
            // Option loading is best-effort; manual entry remains available.
        }
    }

    public func buildPolicyCheckRequest() throws -> PolicyCheckRequest {
        let trimmedIdentity = identityID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedIdentity.isEmpty else {
            throw BovedaError.invalidInput(message: "Identity ID is required.")
        }
        let trimmedAction = action.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedAction.isEmpty else {
            throw BovedaError.invalidInput(message: "Action is required.")
        }
        let trimmedProject = project.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedProject.isEmpty else {
            throw BovedaError.invalidInput(message: "Project slug is required.")
        }
        let trimmedEnvironment = environment.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEnvironment.isEmpty else {
            throw BovedaError.invalidInput(message: "Environment slug is required.")
        }

        let trimmedListener = listener.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedSourceIP = sourceIP.trimmingCharacters(in: .whitespacesAndNewlines)

        return PolicyCheckRequest(
            identityID: trimmedIdentity,
            action: trimmedAction,
            project: trimmedProject,
            environment: trimmedEnvironment,
            path: SecretPath(pathText),
            listener: trimmedListener.isEmpty ? nil : trimmedListener,
            sourceIP: trimmedSourceIP.isEmpty ? nil : trimmedSourceIP
        )
    }

    public func runPolicyCheck() async {
        isCheckingPolicy = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isCheckingPolicy = false }

        do {
            let request = try buildPolicyCheckRequest()
            policyResult = try await dependencies.policy.checkPolicy(request)
            isOffline = false
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func addClaimEntry(key: String = "", value: String = "") {
        claimEntries.append(OIDCClaimEntry(key: key, value: value))
    }

    public func removeClaimEntry(id: UUID) {
        claimEntries.removeAll { $0.id == id }
    }

    public func buildOIDCClaimsDictionary() -> [String: JSONValue] {
        var map: [String: JSONValue] = [:]
        for entry in claimEntries {
            let trimmedKey = entry.key.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedKey.isEmpty else { continue }
            map[trimmedKey] = Self.parseJSONValue(entry.value)
        }
        return map
    }

    public func buildOIDCSimulateRequest() throws -> OIDCSimulateRequest {
        let trimmedIdentity = oidcIdentityID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedIdentity.isEmpty else {
            throw BovedaError.invalidInput(message: "Identity ID is required for OIDC simulation.")
        }

        let trimmedJWT = oidcJWT.trimmingCharacters(in: .whitespacesAndNewlines)
        let claims = buildOIDCClaimsDictionary()
        guard !trimmedJWT.isEmpty || !claims.isEmpty else {
            throw BovedaError.invalidInput(message: "Provide at least one claim or a raw JWT.")
        }

        return OIDCSimulateRequest(
            identityID: trimmedIdentity,
            jwt: trimmedJWT.isEmpty ? nil : trimmedJWT,
            claims: claims.isEmpty ? nil : claims
        )
    }

    public func runOIDCSimulation() async {
        isSimulatingOIDC = true
        policyDeniedReason = nil
        errorMessage = nil
        defer { isSimulatingOIDC = false }

        do {
            let request = try buildOIDCSimulateRequest()
            oidcResult = try await dependencies.policy.simulateOIDC(request)
            isOffline = false
        } catch let error as BovedaError {
            handleError(error)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public static func parseJSONValue(_ rawValue: String) -> JSONValue {
        let trimmed = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed == "true" {
            return .bool(true)
        }
        if trimmed == "false" {
            return .bool(false)
        }
        if trimmed == "null" {
            return .null
        }
        if let integer = Int(trimmed) {
            return .integer(integer)
        }
        if (trimmed.hasPrefix("[") && trimmed.hasSuffix("]"))
            || (trimmed.hasPrefix("{") && trimmed.hasSuffix("}")),
           let data = trimmed.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(JSONValue.self, from: data) {
            return decoded
        }
        return .string(trimmed)
    }

    private func handleError(_ error: BovedaError) {
        switch error {
        case .forbidden(let reason):
            policyDeniedReason = reason.isEmpty ? "Access denied by vault policy." : reason
        case .networkUnavailable, .offlineReadOnly:
            isOffline = true
            appContext.isOffline = true
        case .credentialInvalidated(let reason):
            errorMessage = error.localizedDescription
            Task { await dependencies.onCredentialInvalidated(reason) }
        default:
            errorMessage = error.localizedDescription
        }
    }
}

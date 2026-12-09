// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import LocalAuthentication
import Security

/// Secure storage contract for per-profile Universal Auth client secrets.
public protocol CredentialStoreProtocol: Sendable {
    func saveClientSecret(_ secret: ClientSecret, forProfileID profileID: UUID) async throws
    func loadClientSecret(forProfileID profileID: UUID) async throws -> ClientSecret?
    func deleteClientSecret(forProfileID profileID: UUID) async throws
}

/// Low-level Security.framework seam enabling deterministic verification of Keychain attributes
/// and error mapping in unit tests without accessing the host Keychain.
public protocol KeychainClient: Sendable {
    func makeAccessControl(
        protection: CFTypeRef,
        flags: SecAccessControlCreateFlags
    ) throws -> SecAccessControl
    func add(_ attributes: [String: Any]) -> OSStatus
    func copyMatching(_ query: [String: Any]) -> (status: OSStatus, result: AnyObject?)
    func delete(_ query: [String: Any]) -> OSStatus
}

/// Production `KeychainClient` backed by Security.framework.
public struct SystemKeychainClient: KeychainClient, Sendable {
    public init() {}

    public func makeAccessControl(
        protection: CFTypeRef,
        flags: SecAccessControlCreateFlags
    ) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            protection,
            flags,
            &error
        ) else {
            let reason = error?.takeRetainedValue().localizedDescription
                ?? "Unable to create Keychain access control."
            throw BovedaError.transport(message: reason)
        }
        return accessControl
    }

    public func add(_ attributes: [String: Any]) -> OSStatus {
        SecItemAdd(attributes as CFDictionary, nil)
    }

    public func copyMatching(_ query: [String: Any]) -> (status: OSStatus, result: AnyObject?) {
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        return (status, result)
    }

    public func delete(_ query: [String: Any]) -> OSStatus {
        SecItemDelete(query as CFDictionary)
    }
}

/// Keychain-backed `CredentialStoreProtocol` storing each device profile's Universal Auth client
/// secret as a generic password protected by `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and
/// `.biometryCurrentSet` (enforced by the Secure Enclave and invalidated when biometric enrollment
/// changes).
public final class KeychainCredentialStore: CredentialStoreProtocol, Sendable {
    /// Default Keychain service scoped to Boveda's bundle identifier.
    public static let defaultService = "games.cafecito.platform.boveda.credentials"

    /// Required Keychain accessibility level: unlocked on this device only, never synced or backed up.
    public static let requiredAccessibility = kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String

    /// Required Secure Enclave access control flags: invalidated when biometrics change.
    public static let requiredAccessControlFlags: SecAccessControlCreateFlags = .biometryCurrentSet

    public let service: String
    public let authenticationPrompt: String
    private let client: any KeychainClient

    public init(
        service: String = KeychainCredentialStore.defaultService,
        authenticationPrompt: String = "Authenticate to access Boveda device credentials.",
        client: any KeychainClient = SystemKeychainClient()
    ) {
        self.service = service
        self.authenticationPrompt = authenticationPrompt
        self.client = client
    }

    public func saveClientSecret(_ secret: ClientSecret, forProfileID profileID: UUID) async throws {
        let trimmedData = secret.withRawValue { raw -> Data in
            Data(raw.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
        }
        guard !trimmedData.isEmpty else {
            throw BovedaError.invalidInput(message: "Client secret must not be empty.")
        }

        let accessControl = try client.makeAccessControl(
            protection: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags: Self.requiredAccessControlFlags
        )

        let account = profileID.uuidString
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessControl as String: accessControl,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecValueData as String: trimmedData,
        ]

        let addStatus = client.add(addQuery)
        if addStatus == errSecSuccess {
            return
        }

        if addStatus == errSecDuplicateItem {
            let matchQuery = baseQuery(account: account)
            let deleteStatus = client.delete(matchQuery)
            guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else {
                throw mapWriteStatus(deleteStatus)
            }
            let retryStatus = client.add(addQuery)
            guard retryStatus == errSecSuccess else {
                throw mapWriteStatus(retryStatus)
            }
            return
        }

        throw mapWriteStatus(addStatus)
    }

    public func loadClientSecret(forProfileID profileID: UUID) async throws -> ClientSecret? {
        let context = LAContext()
        context.localizedReason = authenticationPrompt

        var query = baseQuery(account: profileID.uuidString)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context

        let (status, result) = client.copyMatching(query)
        switch status {
        case errSecSuccess:
            guard
                let data = result as? Data,
                let raw = String(data: data, encoding: .utf8)
            else {
                throw BovedaError.credentialInvalidated(reason: .missingCredential)
            }
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else {
                throw BovedaError.credentialInvalidated(reason: .missingCredential)
            }
            return ClientSecret(trimmed)

        case errSecItemNotFound:
            return nil

        case errSecAuthFailed, errSecDecode, errSecVerifyFailed, errSecInvalidItemRef:
            throw BovedaError.credentialInvalidated(reason: .biometricInvalidated)

        case errSecUserCanceled:
            throw BovedaError.unauthorized(detail: "Biometric authentication was cancelled.")

        case errSecInteractionNotAllowed:
            throw BovedaError.forbidden(reason: "Unlock your device to access stored credentials.")

        default:
            throw BovedaError.transport(message: "Keychain read failed (OSStatus \(status)).")
        }
    }

    public func deleteClientSecret(forProfileID profileID: UUID) async throws {
        let status = client.delete(baseQuery(account: profileID.uuidString))
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw BovedaError.transport(message: "Keychain delete failed (OSStatus \(status)).")
        }
    }

    private func baseQuery(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
    }

    private func mapWriteStatus(_ status: OSStatus) -> BovedaError {
        switch status {
        case errSecAuthFailed:
            return .credentialInvalidated(reason: .biometricInvalidated)
        case errSecInteractionNotAllowed:
            return .forbidden(reason: "Unlock your device to save credentials.")
        default:
            return .transport(message: "Keychain write failed (OSStatus \(status)).")
        }
    }
}

/// Thread-safe in-memory `CredentialStoreProtocol` for deterministic unit tests.
public actor InMemoryCredentialStore: CredentialStoreProtocol {
    public private(set) var saveCount = 0
    public private(set) var loadCount = 0
    public private(set) var deleteCount = 0

    private var secrets: [UUID: ClientSecret]
    private var nextError: BovedaError?
    private var persistentLoadError: BovedaError?

    public init(initialSecrets: [UUID: ClientSecret] = [:]) {
        self.secrets = initialSecrets
    }

    public func setNextError(_ error: BovedaError?) {
        self.nextError = error
    }

    public func setPersistentLoadError(_ error: BovedaError?) {
        self.persistentLoadError = error
    }

    public func storedSecret(forProfileID profileID: UUID) -> ClientSecret? {
        secrets[profileID]
    }

    public func saveClientSecret(_ secret: ClientSecret, forProfileID profileID: UUID) async throws {
        if let error = nextError {
            nextError = nil
            throw error
        }
        guard !secret.isEmpty else {
            throw BovedaError.invalidInput(message: "Client secret must not be empty.")
        }
        saveCount += 1
        secrets[profileID] = secret
    }

    public func loadClientSecret(forProfileID profileID: UUID) async throws -> ClientSecret? {
        loadCount += 1
        if let error = nextError {
            nextError = nil
            throw error
        }
        if let error = persistentLoadError {
            throw error
        }
        return secrets[profileID]
    }

    public func deleteClientSecret(forProfileID profileID: UUID) async throws {
        if let error = nextError {
            nextError = nil
            throw error
        }
        deleteCount += 1
        secrets.removeValue(forKey: profileID)
    }
}

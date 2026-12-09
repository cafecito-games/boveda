// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaCredentials
import Foundation
import LocalAuthentication
import Security
import Testing

private final class FakeKeychainClient: KeychainClient, @unchecked Sendable {
    struct RecordedAccessControlRequest {
        let protection: String
        let flags: SecAccessControlCreateFlags
    }

    private let lock = NSLock()
    private var items: [String: Data] = [:]
    private(set) var lastAddedAttributes: [String: Any]?
    private(set) var lastCopyQuery: [String: Any]?
    private(set) var accessControlRequests: [RecordedAccessControlRequest] = []
    private(set) var deleteCallCount = 0
    var forcedCopyStatus: OSStatus?
    var forcedAddStatus: OSStatus?

    func makeAccessControl(
        protection: CFTypeRef,
        flags: SecAccessControlCreateFlags
    ) throws -> SecAccessControl {
        lock.lock()
        let protectionString = (protection as? String) ?? String(describing: protection)
        accessControlRequests.append(
            RecordedAccessControlRequest(protection: protectionString, flags: flags)
        )
        lock.unlock()

        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            protection,
            flags,
            &error
        ) else {
            throw BovedaError.transport(message: "Failed to construct test SecAccessControl.")
        }
        return control
    }

    func add(_ attributes: [String: Any]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        lastAddedAttributes = attributes
        if let forced = forcedAddStatus {
            return forced
        }
        guard
            let service = attributes[kSecAttrService as String] as? String,
            let account = attributes[kSecAttrAccount as String] as? String,
            let data = attributes[kSecValueData as String] as? Data
        else {
            return errSecParam
        }
        let key = "\(service)::\(account)"
        if items[key] != nil {
            return errSecDuplicateItem
        }
        items[key] = data
        return errSecSuccess
    }

    func copyMatching(_ query: [String: Any]) -> (status: OSStatus, result: AnyObject?) {
        lock.lock()
        defer { lock.unlock() }
        lastCopyQuery = query
        if let forced = forcedCopyStatus {
            return (forced, nil)
        }
        guard
            let service = query[kSecAttrService as String] as? String,
            let account = query[kSecAttrAccount as String] as? String
        else {
            return (errSecParam, nil)
        }
        let key = "\(service)::\(account)"
        guard let data = items[key] else {
            return (errSecItemNotFound, nil)
        }
        return (errSecSuccess, data as NSData)
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        deleteCallCount += 1
        guard
            let service = query[kSecAttrService as String] as? String,
            let account = query[kSecAttrAccount as String] as? String
        else {
            return errSecParam
        }
        let key = "\(service)::\(account)"
        guard items.removeValue(forKey: key) != nil else {
            return errSecItemNotFound
        }
        return errSecSuccess
    }
}

private final class FakeBiometricContextClient: BiometricContextClient, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var recordedReasons: [String] = []
    var errorToThrow: (any Error)?

    func evaluateBiometrics(reason: String) async throws {
        let error: (any Error)? = lock.withLock {
            recordedReasons.append(reason)
            return errorToThrow
        }
        if let error {
            throw error
        }
    }
}

@Suite("KeychainAndProfileStoreTests")
struct KeychainAndProfileStoreTests {
    @Test("KeychainCredentialStore enforces WhenUnlockedThisDeviceOnly and biometryCurrentSet")
    func keychainAttributesAndRoundTrip() async throws {
        let client = FakeKeychainClient()
        let store = KeychainCredentialStore(client: client)
        let profileID = UUID()
        let secret = ClientSecret("bvd_cs_super_secret_value")

        try await store.saveClientSecret(secret, forProfileID: profileID)

        #expect(client.accessControlRequests.count == 1)
        #expect(client.accessControlRequests.first?.protection == KeychainCredentialStore.requiredAccessibility)
        #expect(client.accessControlRequests.first?.flags == .biometryCurrentSet)

        let added = try #require(client.lastAddedAttributes)
        #expect(added[kSecClass as String] as? String == (kSecClassGenericPassword as String))
        #expect(added[kSecAttrService as String] as? String == KeychainCredentialStore.defaultService)
        #expect(added[kSecAttrAccount as String] as? String == profileID.uuidString)
        #expect(added[kSecAttrAccessControl as String] != nil)
        #expect(added[kSecAttrAccessible as String] == nil)
        #expect((added[kSecAttrSynchronizable as String] as? Bool) == false)

        let loaded = try await store.loadClientSecret(forProfileID: profileID)
        #expect(loaded == secret)

        // Saving again replaces existing entry via delete + add.
        let rotated = ClientSecret("bvd_cs_rotated_secret")
        try await store.saveClientSecret(rotated, forProfileID: profileID)
        #expect(client.deleteCallCount == 1)
        #expect(try await store.loadClientSecret(forProfileID: profileID) == rotated)

        try await store.deleteClientSecret(forProfileID: profileID)
        #expect(try await store.loadClientSecret(forProfileID: profileID) == nil)
    }

    @Test("KeychainCredentialStore maps biometric invalidation and interaction errors cleanly")
    func keychainErrorMapping() async throws {
        let client = FakeKeychainClient()
        let store = KeychainCredentialStore(client: client)
        let profileID = UUID()

        client.forcedCopyStatus = errSecAuthFailed
        await #expect(throws: BovedaError.credentialInvalidated(reason: .biometricInvalidated)) {
            _ = try await store.loadClientSecret(forProfileID: profileID)
        }

        client.forcedCopyStatus = errSecUserCanceled
        await #expect(throws: BovedaError.unauthorized(detail: "Biometric authentication was cancelled.")) {
            _ = try await store.loadClientSecret(forProfileID: profileID)
        }

        client.forcedCopyStatus = errSecInteractionNotAllowed
        do {
            _ = try await store.loadClientSecret(forProfileID: profileID)
            Issue.record("Expected forbidden error for errSecInteractionNotAllowed.")
        } catch let error as BovedaError {
            if case .forbidden = error {
                // Expected.
            } else {
                Issue.record("Unexpected BovedaError: \(error)")
            }
        }

        client.forcedCopyStatus = errSecItemNotFound
        #expect(try await store.loadClientSecret(forProfileID: profileID) == nil)
    }

    @Test("LocalBiometricGate forwards reason and maps LAError cases cleanly")
    func localBiometricGateMapping() async throws {
        let client = FakeBiometricContextClient()
        let gate = LocalBiometricGate(client: client)

        try await gate.authenticate(reason: "Reveal secret value")
        #expect(client.recordedReasons == ["Reveal secret value"])

        await #expect(throws: BovedaError.invalidInput(message: "Biometric authentication reason must not be empty.")) {
            try await gate.authenticate(reason: "   ")
        }

        client.errorToThrow = LAError(.userCancel)
        await #expect(throws: BovedaError.forbidden(reason: "Biometric authentication was cancelled.")) {
            try await gate.authenticate(reason: "Delete secret")
        }

        client.errorToThrow = LAError(.biometryNotEnrolled)
        await #expect(
            throws: BovedaError.forbidden(reason: "Biometric authentication is not enrolled on this device.")
        ) {
            try await gate.authenticate(reason: "Export backup")
        }
    }

    @Test("UserDefaultsServerProfileStore persists profiles without secrets and manages active ID")
    func userDefaultsProfileStoreLifecycle() async throws {
        let suiteName = "games.cafecito.boveda.tests.\(UUID().uuidString)"
        let store = UserDefaultsServerProfileStore(suiteName: suiteName)
        defer {
            UserDefaults(suiteName: suiteName)?.removePersistentDomain(forName: suiteName)
        }

        let first = ServerProfile(
            name: "Production Vault",
            baseURL: URL(string: "https://vault.example.ts.net")!,
            identityID: "id_prod",
            clientID: "cid_prod",
            createdAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        let second = ServerProfile(
            name: "Staging Vault",
            baseURL: URL(string: "https://staging.example.ts.net")!,
            identityID: "id_stage",
            clientID: "cid_stage",
            createdAt: Date(timeIntervalSince1970: 1_700_001_000)
        )

        #expect(try await store.listProfiles().isEmpty)
        #expect(try await store.activeProfile() == nil)

        try await store.saveProfile(first, setActive: true)
        try await store.saveProfile(second, setActive: false)

        #expect(try await store.listProfiles().count == 2)
        #expect(try await store.activeProfile() == first)

        // Verify stored UserDefaults payload carries no secrets or tokens.
        let persistedData = try #require(
            UserDefaults(suiteName: suiteName)?.data(forKey: UserDefaultsServerProfileStore.defaultProfilesKey)
        )
        let persistedJSON = try #require(String(bytes: persistedData, encoding: .utf8)).lowercased()
        #expect(!persistedJSON.contains("secret"))
        #expect(!persistedJSON.contains("token"))

        try await store.setActiveProfile(id: second.id)
        #expect(try await store.activeProfile() == second)

        try await store.removeProfile(id: second.id)
        #expect(try await store.listProfiles() == [first])
        #expect(try await store.activeProfile() == first)

        await #expect(throws: BovedaError.notFound) {
            try await store.setActiveProfile(id: UUID())
        }
    }
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation

/// `UserDefaults`-backed store persisting non-sensitive enrolled `ServerProfile` metadata and
/// the active profile identifier.
///
/// Never stores client secrets, bearer tokens, or secret values.
public actor UserDefaultsServerProfileStore: ServerProfileStoreProtocol {
    public static let defaultProfilesKey = "games.cafecito.platform.boveda.serverProfiles"
    public static let defaultActiveProfileIDKey = "games.cafecito.platform.boveda.activeServerProfileID"

    private let suiteName: String?
    private let profilesKey: String
    private let activeProfileIDKey: String
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(
        suiteName: String? = nil,
        profilesKey: String = UserDefaultsServerProfileStore.defaultProfilesKey,
        activeProfileIDKey: String = UserDefaultsServerProfileStore.defaultActiveProfileIDKey
    ) {
        self.suiteName = suiteName
        self.profilesKey = profilesKey
        self.activeProfileIDKey = activeProfileIDKey
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        self.encoder = encoder
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        self.decoder = decoder
    }

    public func listProfiles() async throws -> [ServerProfile] {
        try loadProfiles()
    }

    public func activeProfile() async throws -> ServerProfile? {
        let profiles = try loadProfiles()
        guard let activeID = readActiveProfileID() else {
            return nil
        }
        return profiles.first { $0.id == activeID }
    }

    public func saveProfile(_ profile: ServerProfile, setActive: Bool) async throws {
        var profiles = try loadProfiles()
        if let existingIndex = profiles.firstIndex(where: { $0.id == profile.id }) {
            profiles[existingIndex] = profile
        } else {
            profiles.append(profile)
        }
        try persistProfiles(profiles)

        if setActive || readActiveProfileID() == nil {
            writeActiveProfileID(profile.id)
        }
    }

    public func setActiveProfile(id: UUID) async throws {
        let profiles = try loadProfiles()
        guard profiles.contains(where: { $0.id == id }) else {
            throw BovedaError.notFound
        }
        writeActiveProfileID(id)
    }

    public func removeProfile(id: UUID) async throws {
        var profiles = try loadProfiles()
        guard let existingIndex = profiles.firstIndex(where: { $0.id == id }) else {
            throw BovedaError.notFound
        }
        profiles.remove(at: existingIndex)
        try persistProfiles(profiles)

        if readActiveProfileID() == id {
            writeActiveProfileID(profiles.first?.id)
        }
    }

    /// Removes all persisted profiles and clears the active profile identifier.
    public func clearAll() {
        let defaults = userDefaults()
        defaults.removeObject(forKey: profilesKey)
        defaults.removeObject(forKey: activeProfileIDKey)
    }

    private func userDefaults() -> UserDefaults {
        if let suiteName, let suite = UserDefaults(suiteName: suiteName) {
            return suite
        }
        return .standard
    }

    private func loadProfiles() throws -> [ServerProfile] {
        guard let data = userDefaults().data(forKey: profilesKey) else {
            return []
        }
        do {
            return try decoder.decode([ServerProfile].self, from: data)
        } catch {
            throw BovedaError.transport(message: "Failed to decode saved server profiles.")
        }
    }

    private func persistProfiles(_ profiles: [ServerProfile]) throws {
        do {
            let data = try encoder.encode(profiles)
            userDefaults().set(data, forKey: profilesKey)
        } catch {
            throw BovedaError.transport(message: "Failed to encode server profiles.")
        }
    }

    private func readActiveProfileID() -> UUID? {
        guard let raw = userDefaults().string(forKey: activeProfileIDKey) else {
            return nil
        }
        return UUID(uuidString: raw)
    }

    private func writeActiveProfileID(_ id: UUID?) {
        let defaults = userDefaults()
        if let id {
            defaults.set(id.uuidString, forKey: activeProfileIDKey)
        } else {
            defaults.removeObject(forKey: activeProfileIDKey)
        }
    }
}

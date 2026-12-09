// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCache
import BovedaCore
import Foundation
import SwiftData
import Testing

@Suite("CacheSchemaReflectionTests")
struct CacheSchemaReflectionTests {
    private static let forbiddenNameSubstrings = [
        "value",
        "secret",
        "plaintext",
        "ciphertext",
        "token",
        "payload",
        "rawbytes",
    ]

    private static let allowedSecretExceptions: Set<String> = [
        "secretcount",
    ]

    private static let forbiddenTypeIdentifiers = [
        "Data",
        "Optional<Data>",
        "Array<UInt8>",
        "Optional<Array<UInt8>>",
        "SecretValue",
        "Optional<SecretValue>",
        "AccessToken",
        "Optional<AccessToken>",
        "ClientSecret",
        "Optional<ClientSecret>",
    ]

    @Test("SwiftData schema entities contain zero value or secret-bearing properties or binary types")
    func swiftDataSchemaContainsNoValueProperties() throws {
        let schema = Schema([
            CachedProject.self,
            CachedEnvironment.self,
            CachedFolder.self,
            CachedSecretMetadata.self,
            CachedScopeState.self,
        ])

        let entityNames = Set(schema.entities.map(\.name))
        #expect(entityNames.contains("CachedProject"))
        #expect(entityNames.contains("CachedEnvironment"))
        #expect(entityNames.contains("CachedFolder"))
        #expect(entityNames.contains("CachedSecretMetadata"))
        #expect(entityNames.contains("CachedScopeState"))

        for entity in schema.entities {
            #expect(!entity.properties.isEmpty, "Entity \(entity.name) should declare properties.")

            for property in entity.properties {
                Self.assertSafePropertyName(property.name, owner: entity.name)

                let typeDescription = String(describing: property.valueType)
                for forbiddenType in Self.forbiddenTypeIdentifiers {
                    #expect(
                        typeDescription != forbiddenType,
                        "Forbidden type '\(typeDescription)' on '\(entity.name).\(property.name)'."
                    )
                }
                let typeID = ObjectIdentifier(property.valueType)
                #expect(typeID != ObjectIdentifier(Data.self))
                #expect(typeID != ObjectIdentifier(Data?.self))
                #expect(typeID != ObjectIdentifier([UInt8].self))
                #expect(typeID != ObjectIdentifier([UInt8]?.self))
                #expect(typeID != ObjectIdentifier(SecretValue.self))
                #expect(typeID != ObjectIdentifier(SecretValue?.self))
            }
        }
    }

    @Test("Runtime Mirror inspection over all @Model instances confirms zero secret value storage")
    func runtimeMirrorContainsNoSecretValues() throws {
        for (typeName, instance) in Self.sampleModelInstances() {
            let mirror = Mirror(reflecting: instance)
            for child in mirror.children {
                guard let label = child.label, !label.hasPrefix("_$") else {
                    continue
                }
                let cleaned = label.trimmingCharacters(in: CharacterSet(charactersIn: "_"))
                Self.assertSafePropertyName(cleaned, owner: typeName)

                let childTypeID = ObjectIdentifier(type(of: child.value))
                #expect(childTypeID != ObjectIdentifier(Data.self))
                #expect(childTypeID != ObjectIdentifier([UInt8].self))
                #expect(childTypeID != ObjectIdentifier(SecretValue.self))
            }
        }
    }

    private static func assertSafePropertyName(_ name: String, owner: String) {
        let normalizedName = name.lowercased()
        guard !allowedSecretExceptions.contains(normalizedName) else {
            return
        }
        for forbidden in forbiddenNameSubstrings {
            #expect(
                !normalizedName.contains(forbidden),
                "Forbidden property '\(name)' on '\(owner)' matches '\(forbidden)'."
            )
        }
    }

    private static func sampleModelInstances() -> [(String, Any)] {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let profileID = UUID()
        let project = CachedProject(
            profileID: profileID,
            slug: "web",
            name: "Web",
            createdAt: now,
            updatedAt: now,
            syncedAt: now
        )
        let environment = CachedEnvironment(
            profileID: profileID,
            projectSlug: "web",
            slug: "prod",
            name: "prod",
            sortOrder: 0,
            createdAt: now,
            project: project
        )
        let folder = CachedFolder(
            profileID: profileID,
            projectSlug: "web",
            environmentSlug: "prod",
            path: "/db",
            name: "db",
            secretCount: 2,
            createdAt: now,
            syncedAt: now
        )
        return [
            ("CachedProject", project),
            ("CachedEnvironment", environment),
            ("CachedFolder", folder),
            ("CachedSecretMetadata", Self.makeMetadata(profileID: profileID, date: now)),
            ("CachedScopeState", Self.makeScopeState(profileID: profileID, date: now)),
        ]
    }

    private static func makeMetadata(profileID: UUID, date: Date) -> CachedSecretMetadata {
        CachedSecretMetadata(
            profileID: profileID,
            projectSlug: "web",
            environmentSlug: "prod",
            path: "/db",
            name: "DATABASE_URL",
            version: 1,
            byteLength: 42,
            sha256: "abc123",
            createdAt: date,
            updatedAt: date,
            createdBy: "id_1",
            updatedBy: "id_1",
            syncedAt: date
        )
    }

    private static func makeScopeState(profileID: UUID, date: Date) -> CachedScopeState {
        CachedScopeState(
            profileID: profileID,
            projectSlug: "web",
            environmentSlug: "prod",
            path: "/db",
            recursive: false,
            contentKind: "metadata",
            syncedAt: date
        )
    }
}

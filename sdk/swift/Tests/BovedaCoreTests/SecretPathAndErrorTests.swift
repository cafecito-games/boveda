// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import Testing

@Suite("SecretPath, BovedaError, and JSONValue")
struct SecretPathAndErrorTests {
    @Test("SecretPath normalizes slashes, components, parent, and appending")
    func secretPathNormalization() {
        #expect(SecretPath("").rawValue == "/")
        #expect(SecretPath("/").isRoot)
        #expect(SecretPath("///").rawValue == "/")
        #expect(SecretPath("services/auth/").rawValue == "/services/auth")
        #expect(SecretPath("//services//auth///").rawValue == "/services/auth")

        let path = SecretPath("/services/auth")
        #expect(path.components == ["services", "auth"])
        #expect(path.lastComponent == "auth")
        #expect(path.parent == SecretPath("/services"))
        #expect(path.parent?.parent == .root)
        #expect(SecretPath.root.parent == nil)
        #expect(SecretPath.root.appending("services").appending("auth") == path)
    }

    @Test("BovedaError preserves policy denial reasons and conflict versions")
    func errorDescriptions() {
        let policyReason = "identity is restricted to private listener (network_scope=private_only)"
        let forbidden = BovedaError.forbidden(reason: policyReason)
        #expect(forbidden.errorDescription == policyReason)

        let conflict = BovedaError.conflict(currentVersion: 7)
        #expect(conflict.errorDescription?.contains("7") == true)

        let rateLimited = BovedaError.rateLimited(retryAfter: 12.2)
        #expect(rateLimited.errorDescription?.contains("13") == true)
    }

    @Test("JSONValue round-trips through JSONEncoder and JSONDecoder")
    func jsonValueCodableRoundTrip() throws {
        let original: [String: JSONValue] = [
            "repository": .string("cafecito-games/boveda"),
            "run_number": .integer(42),
            "active": .bool(true),
            "tags": .array([.string("ios"), .string("release")]),
            "meta": .object(["nested": .null]),
        ]
        let encoded = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode([String: JSONValue].self, from: encoded)
        #expect(decoded == original)
    }
}

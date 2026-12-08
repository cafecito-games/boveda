// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import Testing

@Suite("Sensitive Values & Redaction")
struct SensitiveValuesTests {
    @Test("SecretValue redacts description, debugDescription, reflection, and dump")
    func secretValueRedaction() {
        let plaintext = "super-secret-production-password-987654321"
        let secret = SecretValue(utf8: plaintext)

        #expect(secret.byteCount == plaintext.utf8.count)
        #expect(secret.description == "SecretValue(\(plaintext.utf8.count) bytes, redacted)")
        #expect(secret.debugDescription == secret.description)
        #expect(!String(describing: secret).contains(plaintext))
        #expect(!String(reflecting: secret).contains(plaintext))
        #expect(!"\(secret)".contains(plaintext))

        var dumped = ""
        dump(secret, to: &dumped)
        #expect(!dumped.contains(plaintext))

        let mirror = Mirror(reflecting: secret)
        for child in mirror.children {
            #expect(!String(describing: child.value).contains(plaintext))
        }

        #expect(!(SecretValue.self is any Encodable.Type))
        #expect(!(SecretValue.self is any Codable.Type))

        let extracted = secret.withPlaintext { $0 }
        #expect(extracted == plaintext)
    }

    @Test("AccessToken redacts all descriptions and reflection and is not Encodable")
    func accessTokenRedaction() {
        let rawToken = "bvd_tok_live_9999999999_secret_token"
        let token = AccessToken(rawToken)

        #expect(!token.isEmpty)
        #expect(token.description == "AccessToken(redacted)")
        #expect(token.debugDescription == "AccessToken(redacted)")
        #expect(!String(describing: token).contains(rawToken))
        #expect(!String(reflecting: token).contains(rawToken))

        var dumped = ""
        dump(token, to: &dumped)
        #expect(!dumped.contains(rawToken))

        #expect(!(AccessToken.self is any Encodable.Type))
        #expect(token.withRawValue { $0 } == rawToken)
    }

    @Test("ClientSecret redacts all descriptions and reflection and is not Encodable")
    func clientSecretRedaction() {
        let rawSecret = "bvd_cs_live_1111111111_client_secret"
        let clientSecret = ClientSecret(rawSecret)

        #expect(!clientSecret.isEmpty)
        #expect(clientSecret.description == "ClientSecret(redacted)")
        #expect(clientSecret.debugDescription == "ClientSecret(redacted)")
        #expect(!String(describing: clientSecret).contains(rawSecret))
        #expect(!String(reflecting: clientSecret).contains(rawSecret))

        var dumped = ""
        dump(clientSecret, to: &dumped)
        #expect(!dumped.contains(rawSecret))

        #expect(!(ClientSecret.self is any Encodable.Type))
        #expect(clientSecret.withRawValue { $0 } == rawSecret)
    }

    @Test("SecretRecord and SecretVersion redact embedded secret values")
    func secretContainersRedaction() {
        let now = Date(timeIntervalSince1970: 1_768_478_400)
        let secretPlaintext = "composite-secret-value-xyz"

        let meta = SecretMetadata(
            project: "platform",
            environment: "prod",
            path: SecretPath("/app"),
            name: "api_key",
            version: 1,
            byteLength: secretPlaintext.utf8.count,
            sha256: "abc",
            createdAt: now,
            updatedAt: now,
            createdBy: "tester",
            updatedBy: "tester"
        )
        let record = SecretRecord(metadata: meta, value: SecretValue(utf8: secretPlaintext), encoding: .utf8)
        #expect(!String(describing: record).contains(secretPlaintext))
        #expect(!(SecretRecord.self is any Encodable.Type))

        let version = SecretVersion(
            version: 1,
            byteLength: secretPlaintext.utf8.count,
            sha256: "abc",
            createdAt: now,
            createdBy: "tester",
            value: SecretValue(utf8: secretPlaintext),
            encoding: .utf8
        )
        #expect(!String(describing: version).contains(secretPlaintext))
        #expect(!(SecretVersion.self is any Encodable.Type))
    }

    @Test("TokenResponse, MintedClientSecret, and EnrollmentPayload redact credentials")
    func credentialContainersRedaction() {
        let now = Date(timeIntervalSince1970: 1_768_478_400)
        let rawToken = "bvd_tok_composite_xyz"
        let rawClientSecret = "bvd_cs_composite_xyz"

        let tokenResponse = TokenResponse(
            accessToken: AccessToken(rawToken),
            tokenType: "Bearer",
            expiresAt: now.addingTimeInterval(900),
            maxExpiresAt: now.addingTimeInterval(3600),
            identityID: "worker",
            identityName: "Worker"
        )
        #expect(!String(describing: tokenResponse).contains(rawToken))
        #expect(!(TokenResponse.self is any Encodable.Type))

        let minted = MintedClientSecret(
            secretID: "csec_1",
            clientID: "worker",
            clientSecret: ClientSecret(rawClientSecret),
            prefix: "bvd_cs_comp",
            createdAt: now
        )
        #expect(!String(describing: minted).contains(rawClientSecret))
        #expect(!(MintedClientSecret.self is any Encodable.Type))

        let enrollment = EnrollmentPayload(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            identityID: "boveda-ios-phone",
            clientID: "boveda-ios-phone",
            clientSecret: ClientSecret(rawClientSecret),
            name: "boveda-ios-phone"
        )
        #expect(!String(describing: enrollment).contains(rawClientSecret))
        var dumpedEnrollment = ""
        dump(enrollment, to: &dumpedEnrollment)
        #expect(!dumpedEnrollment.contains(rawClientSecret))
        #expect(!(EnrollmentPayload.self is any Encodable.Type))
    }

    @Test(
        "UTF-8 values round-trip byte-for-byte with utf8 encoding",
        arguments: [
            "",
            "simple-ascii-secret",
            "line1\nline2\twith spaces",
            "café-bóveda-🔐-日本語",
            "null-byte-\0-still-valid-utf8",
        ]
    )
    func utf8WireRoundTrip(plaintext: String) throws {
        let originalBytes = Array(plaintext.utf8)
        let secret = SecretValue(bytes: originalBytes)

        #expect(secret.isUTF8)
        #expect(secret.preferredEncoding == .utf8)

        let encoded = secret.wireEncoded()
        #expect(encoded.encoding == .utf8)
        #expect(encoded.value == plaintext)

        let decoded = try SecretValue(wireValue: encoded.value, encoding: encoded.encoding)
        #expect(decoded == secret)
        #expect(decoded.withBytes { $0 } == originalBytes)
        #expect(decoded.withUTF8Plaintext { $0 } == plaintext)
    }

    @Test(
        "Non-UTF-8 binary values round-trip byte-for-byte with base64 encoding",
        arguments: [
            [UInt8]([0xFF, 0xFE, 0x00, 0x80, 0x01, 0xAB, 0xCD]),
            [UInt8]([0xC2]),
            [UInt8]([0xC0, 0xAF]),
            [UInt8]([0xED, 0xA0, 0x80]),
            Array((0...255).map(UInt8.init)),
        ]
    )
    func binaryWireRoundTrip(rawBytes: [UInt8]) throws {
        let secret = SecretValue(bytes: rawBytes)

        #expect(!secret.isUTF8)
        #expect(secret.preferredEncoding == .base64)
        #expect(secret.withUTF8Plaintext { $0 } == nil)

        let encoded = secret.wireEncoded()
        #expect(encoded.encoding == .base64)
        #expect(encoded.value == Data(rawBytes).base64EncodedString())

        let decoded = try SecretValue(wireValue: encoded.value, encoding: encoded.encoding)
        #expect(decoded == secret)
        #expect(decoded.withBytes { $0 } == rawBytes)
    }

    @Test("Wire decoding handles empty encoding as UTF-8 and rejects invalid base64 or unknown encodings")
    func wireDecodeEdgeCases() throws {
        let defaultUTF8 = try SecretValue(wireValue: "hello", encodingString: "")
        #expect(defaultUTF8.withBytes { $0 } == Array("hello".utf8))

        let nilEncoding = try SecretValue(wireValue: "world", encodingString: nil)
        #expect(nilEncoding.withBytes { $0 } == Array("world".utf8))

        #expect(throws: BovedaError.self) {
            _ = try SecretValue(wireValue: "not-valid-base64!!!", encoding: .base64)
        }
        #expect(throws: BovedaError.self) {
            _ = try SecretValue(wireValue: "abc", encodingString: "hex")
        }
    }

    @Test("EnrollmentPayload decodes valid QR JSON and rejects malformed payloads")
    func enrollmentPayloadDecoding() throws {
        let validJSON = """
        {
          "v": 1,
          "url": "https://boveda.example.ts.net",
          "identity_id": "boveda-ios-iphone",
          "client_id": "boveda-ios-iphone",
          "client_secret": "bvd_cs_qr_secret_123",
          "name": "boveda-ios-iphone"
        }
        """

        let payload = try EnrollmentPayload.decode(from: validJSON)
        #expect(payload.version == 1)
        #expect(payload.baseURL.absoluteString == "https://boveda.example.ts.net")
        #expect(payload.identityID == "boveda-ios-iphone")
        #expect(payload.clientID == "boveda-ios-iphone")
        #expect(payload.name == "boveda-ios-iphone")
        #expect(payload.clientSecret.withRawValue { $0 } == "bvd_cs_qr_secret_123")

        let badVersion = """
        {"v":2,"url":"https://boveda.example.ts.net","identity_id":"a","client_id":"a","client_secret":"b","name":"c"}
        """
        #expect(throws: BovedaError.self) {
            _ = try EnrollmentPayload.decode(from: badVersion)
        }

        let badURL = """
        {"v":1,"url":"ftp://invalid","identity_id":"a","client_id":"a","client_secret":"b","name":"c"}
        """
        #expect(throws: BovedaError.self) {
            _ = try EnrollmentPayload.decode(from: badURL)
        }
    }
}

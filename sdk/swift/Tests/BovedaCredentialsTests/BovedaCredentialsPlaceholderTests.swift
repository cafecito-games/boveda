// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

@testable import BovedaCredentials
import Testing

@Suite("BovedaCredentialsPlaceholderTests")
struct BovedaCredentialsPlaceholderTests {
    @Test("Module imports cleanly")
    func moduleImportsCleanly() {
        #expect(BovedaCredentialsModule.self == BovedaCredentialsModule.self)
    }
}

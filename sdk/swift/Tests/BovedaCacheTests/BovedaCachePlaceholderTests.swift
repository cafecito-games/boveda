// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

@testable import BovedaCache
import Testing

@Suite("BovedaCachePlaceholderTests")
struct BovedaCachePlaceholderTests {
    @Test("Module imports cleanly")
    func moduleImportsCleanly() {
        #expect(BovedaCacheModule.self == BovedaCacheModule.self)
    }
}

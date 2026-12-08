// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import UIKit
import UniformTypeIdentifiers

/// UIKit clipboard service that marks sensitive secret copies as local-only with an automatic
/// expiration date so values never sync over Universal Clipboard.
struct UIPasteboardClipboardService: ClipboardService, Sendable {
    func copySensitive(_ value: SecretValue, expiresAfter: TimeInterval) async {
        let clampedLifetime = max(1, expiresAfter)
        let expirationDate = Date().addingTimeInterval(clampedLifetime)
        value.withPlaintext { plaintext in
            UIPasteboard.general.setItems(
                [[UTType.utf8PlainText.identifier: plaintext]],
                options: [
                    .localOnly: true,
                    .expirationDate: expirationDate,
                ]
            )
        }
    }

    func copyText(_ text: String) async {
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: text]],
            options: [.localOnly: true]
        )
    }
}

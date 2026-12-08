// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Banner informing the user that cached metadata is shown read-only and offline writes are refused
/// because secret plaintext is never queued on disk.
public struct OfflineReadOnlyBanner: View {
    public static let defaultWriteRefusalReason =
        "Edits are refused while offline rather than queued. "
        + "A queued write would have to hold plaintext on this device."

    private let cachedDescription: String?
    private let showsWriteRefusalNote: Bool
    private let onRetry: (() -> Void)?

    public init(
        cachedDescription: String? = nil,
        showsWriteRefusalNote: Bool = true,
        onRetry: (() -> Void)? = nil
    ) {
        self.cachedDescription = cachedDescription
        self.showsWriteRefusalNote = showsWriteRefusalNote
        self.onRetry = onRetry
    }

    private var summaryDetail: String {
        let base: String
        if let cachedDescription, !cachedDescription.isEmpty {
            base = "Showing names and versions cached \(cachedDescription). Values need a connection."
        } else {
            base = "Showing cached metadata only. Secret values need a live connection."
        }

        if showsWriteRefusalNote {
            return "\(base) \(Self.defaultWriteRefusalReason)"
        }
        return base
    }

    public var body: some View {
        BovedaBanner(
            tone: .offline,
            title: "Offline — read only",
            detail: summaryDetail,
            actionTitle: onRetry == nil ? nil : "Retry connection",
            action: onRetry
        )
    }
}

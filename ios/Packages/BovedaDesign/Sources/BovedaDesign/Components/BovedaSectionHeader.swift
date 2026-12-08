// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import SwiftUI

/// Uppercase tracked section header with an optional trailing action or badge.
public struct BovedaSectionHeader<Trailing: View>: View {
    private let title: String
    private let trailing: Trailing

    public init(_ title: String, @ViewBuilder trailing: () -> Trailing) {
        self.title = title
        self.trailing = trailing()
    }

    public var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: BovedaSpacing.small) {
            Text(title.uppercased())
                .font(BovedaTypography.sectionHeader)
                .tracking(0.8)
                .foregroundStyle(BovedaColors.textTertiary)
            Spacer(minLength: BovedaSpacing.small)
            trailing
        }
        .padding(.horizontal, 2)
    }
}

public extension BovedaSectionHeader where Trailing == EmptyView {
    init(_ title: String) {
        self.init(title) {
            EmptyView()
        }
    }
}

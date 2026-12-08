// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaDesign
import SwiftUI

/// Entry point for the Boveda iOS and iPadOS client.
///
/// Applies a dark vault privacy shield overlay whenever `scenePhase` leaves `.active` so
/// app-switcher snapshots never expose secret values or sensitive metadata.
@main
struct BovedaApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var container = AppContainer()

    var body: some Scene {
        WindowGroup {
            ZStack {
                RootView(container: container)

                if scenePhase != .active {
                    PrivacyShieldView()
                        .transition(.opacity)
                        .zIndex(100)
                }
            }
            .preferredColorScheme(.dark)
            .task {
                await container.bootstrap()
            }
        }
    }
}

/// Full-screen vault privacy shield displayed while the application is inactive or backgrounded.
private struct PrivacyShieldView: View {
    var body: some View {
        ZStack {
            BovedaColors.groundDeep
                .ignoresSafeArea()

            VStack(spacing: BovedaSpacing.large) {
                ZStack {
                    RoundedRectangle(cornerRadius: BovedaRadius.sheet, style: .continuous)
                        .fill(BovedaColors.accent.opacity(0.14))
                        .frame(width: 80, height: 80)
                        .overlay(
                            RoundedRectangle(cornerRadius: BovedaRadius.sheet, style: .continuous)
                                .strokeBorder(BovedaColors.accent.opacity(0.32), lineWidth: 1)
                        )

                    Image(systemName: "lock.fill")
                        .font(.system(size: 34, weight: .semibold))
                        .foregroundStyle(BovedaColors.accent)
                }

                Text("Boveda")
                    .font(BovedaTypography.title)
                    .foregroundStyle(BovedaColors.textPrimary)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Boveda locked")
        .accessibilityIdentifier("privacy-shield-overlay")
    }
}

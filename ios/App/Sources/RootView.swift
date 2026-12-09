// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureActivity
import FeatureAdmin
import FeatureBrowse
import FeatureEnrollment
import FeatureSettings
import FeatureShared
import SwiftUI

/// Top-level sections shared across iPhone tabs and the iPad sidebar.
enum AppSection: String, CaseIterable, Identifiable, Hashable {
    case browse
    case activity
    case admin
    case settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .browse:
            "Browse"
        case .activity:
            "Activity"
        case .admin:
            "Admin"
        case .settings:
            "Settings"
        }
    }

    var systemImage: String {
        switch self {
        case .browse:
            "lock.shield"
        case .activity:
            "clock.arrow.circlepath"
        case .admin:
            "slider.horizontal.3"
        case .settings:
            "gearshape"
        }
    }
}

/// Adaptive root view switching between Enrollment, iPhone `TabView`, and iPad `NavigationSplitView`.
struct RootView: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Bindable var container: AppContainer

    var body: some View {
        Group {
            if container.isBootstrapping {
                BovedaLoadingView("Opening vault…")
                    .bovedaScreenBackground()
            } else if container.activeProfile == nil || container.needsReEnrollment {
                EnrollmentFlowView(
                    dependencies: container.dependencies,
                    isReEnrollment: container.needsReEnrollment,
                    reEnrollmentReason: container.reEnrollmentReason,
                    reEnrollmentMessage: container.reEnrollmentMessage
                ) { profile in
                    Task {
                        await container.handleEnrolled(profile)
                    }
                }
                .id(container.sessionGeneration)
            } else if horizontalSizeClass == .regular {
                IPadRootView(container: container)
                    .id(container.sessionGeneration)
            } else {
                IPhoneTabRootView(container: container)
                    .id(container.sessionGeneration)
            }
        }
        .sheet(isPresented: $container.isShowingAddServerSheet) {
            NavigationStack {
                EnrollmentFlowView(dependencies: container.dependencies) { profile in
                    Task {
                        await container.handleEnrolled(profile)
                    }
                }
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") {
                            container.isShowingAddServerSheet = false
                        }
                    }
                }
            }
        }
    }
}

/// Compact-width iPhone root hosting four independent `NavigationStack` tabs.
private struct IPhoneTabRootView: View {
    let container: AppContainer
    @State private var selectedSection: AppSection = .browse

    var body: some View {
        TabView(selection: $selectedSection) {
            NavigationStack {
                BrowseView(
                    dependencies: container.dependencies,
                    appContext: container.appContext,
                    showsContextChips: true
                )
            }
            .tabItem {
                Label(AppSection.browse.title, systemImage: AppSection.browse.systemImage)
            }
            .tag(AppSection.browse)

            NavigationStack {
                ActivityView(
                    dependencies: container.dependencies,
                    appContext: container.appContext
                )
            }
            .tabItem {
                Label(AppSection.activity.title, systemImage: AppSection.activity.systemImage)
            }
            .tag(AppSection.activity)

            NavigationStack {
                AdminHomeView(
                    dependencies: container.dependencies,
                    appContext: container.appContext
                )
            }
            .tabItem {
                Label(AppSection.admin.title, systemImage: AppSection.admin.systemImage)
            }
            .tag(AppSection.admin)

            NavigationStack {
                SettingsHomeView(
                    dependencies: container.dependencies,
                    appContext: container.appContext,
                    onAddServer: {
                        container.isShowingAddServerSheet = true
                    }
                )
            }
            .tabItem {
                Label(AppSection.settings.title, systemImage: AppSection.settings.systemImage)
            }
            .tag(AppSection.settings)
        }
        .tint(BovedaColors.accent)
    }
}

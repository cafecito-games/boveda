// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import FeatureShared
import Foundation
import SwiftUI

struct ActivityFilterSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: ActivityViewModel
    let appContext: AppContext

    @State private var useCustomSince = false
    @State private var useCustomUntil = false
    @State private var customSinceDate = Date().addingTimeInterval(-86_400)
    @State private var customUntilDate = Date()

    var body: some View {
        NavigationStack {
            Form {
                timeRangeSection
                identityAndActionSection
                scopeSection
            }
            .scrollContentBackground(.hidden)
            .bovedaScreenBackground(color: BovedaColors.sheetBackground)
            .navigationTitle("Filter Activity")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Reset") {
                        Task {
                            await viewModel.resetFilters()
                            dismiss()
                        }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Apply") {
                        if viewModel.timeRange == .custom {
                            viewModel.customSince = useCustomSince ? customSinceDate : nil
                            viewModel.customUntil = useCustomUntil ? customUntilDate : nil
                        }
                        Task {
                            await viewModel.loadEvents()
                            dismiss()
                        }
                    }
                }
            }
            .onAppear {
                if let since = viewModel.customSince {
                    useCustomSince = true
                    customSinceDate = since
                }
                if let until = viewModel.customUntil {
                    useCustomUntil = true
                    customUntilDate = until
                }
            }
        }
    }

    private var timeRangeSection: some View {
        Section("Time Range") {
            Picker("Window", selection: $viewModel.timeRange) {
                ForEach(ActivityTimeRange.allCases) { range in
                    Text(range.label).tag(range)
                }
            }
            .pickerStyle(.segmented)

            if viewModel.timeRange == .custom {
                Toggle("Start time", isOn: $useCustomSince)
                if useCustomSince {
                    DatePicker("Since", selection: $customSinceDate)
                }

                Toggle("End time", isOn: $useCustomUntil)
                if useCustomUntil {
                    DatePicker("Until", selection: $customUntilDate)
                }
            }
        }
    }

    private var identityAndActionSection: some View {
        Section("Identity & Action") {
            TextField("Identity ID or name", text: $viewModel.identityFilter)
                .font(BovedaTypography.monoBody)
                .autocorrectionDisabled(true)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif

            TextField("Action (e.g. secret.read)", text: $viewModel.actionFilter)
                .font(BovedaTypography.monoBody)
                .autocorrectionDisabled(true)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: BovedaSpacing.xSmall) {
                    ForEach(ActivityViewModel.commonActions, id: \.self) { action in
                        Button(action) {
                            viewModel.actionFilter = action
                        }
                        .font(BovedaTypography.monoCaption)
                        .buttonStyle(.bordered)
                    }
                }
                .padding(.vertical, 4)
            }
        }
    }

    private var scopeSection: some View {
        Section("Scope") {
            TextField("Project slug", text: $viewModel.projectFilter)
                .font(BovedaTypography.monoBody)
                .autocorrectionDisabled(true)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif

            if !appContext.projects.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: BovedaSpacing.xSmall) {
                        ForEach(appContext.projects) { project in
                            Button(project.slug) {
                                viewModel.projectFilter = project.slug
                            }
                            .font(BovedaTypography.monoCaption)
                            .buttonStyle(.bordered)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }

            TextField("Environment slug", text: $viewModel.environmentFilter)
                .font(BovedaTypography.monoBody)
                .autocorrectionDisabled(true)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif

            Picker("Outcome", selection: $viewModel.outcomeFilter) {
                Text("Any").tag("")
                Text("allowed").tag("allowed")
                Text("denied").tag("denied")
                Text("error").tag("error")
            }
        }
    }
}

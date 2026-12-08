// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaDesign
import Foundation
import SwiftUI

/// Displays secret-free HTTP request diagnostics (request IDs, methods, paths, status codes, and timings only).
public struct DiagnosticsView: View {
    private let viewModel: SettingsViewModel
    @State private var didCopySummary = false

    public init(viewModel: SettingsViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BovedaSpacing.large) {
                BovedaBanner(
                    tone: .info,
                    title: "Secret-free transport diagnostics",
                    detail: "Records request IDs, HTTP methods, paths, status codes, and latencies only. "
                        + "No bearer tokens, client secrets, or secret values are ever captured."
                )

                actionButtons

                if viewModel.diagnostics.isEmpty {
                    BovedaEmptyStateView(
                        systemImage: "waveform.path.ecg",
                        title: "No diagnostics recorded",
                        message: "Recent API requests will appear here with correlation IDs and timings."
                    )
                } else {
                    LazyVStack(spacing: BovedaSpacing.small) {
                        ForEach(viewModel.diagnostics) { entry in
                            DiagnosticRowCard(entry: entry)
                        }
                    }
                }
            }
            .padding(.horizontal, BovedaSpacing.screenHorizontal)
            .padding(.vertical, BovedaSpacing.large)
        }
        .bovedaScreenBackground()
        .navigationTitle("Diagnostics")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .refreshable {
            await viewModel.loadDiagnostics()
        }
        .task {
            await viewModel.loadDiagnostics()
        }
    }

    private var actionButtons: some View {
        HStack(spacing: BovedaSpacing.small) {
            Button {
                Task {
                    await viewModel.copyDiagnosticsSummary()
                    didCopySummary = true
                }
            } label: {
                HStack(spacing: BovedaSpacing.xSmall) {
                    Image(systemName: didCopySummary ? "checkmark" : "doc.on.doc")
                    Text(didCopySummary ? "Copied summary" : "Copy summary")
                }
                .font(BovedaTypography.subheadlineStrong)
                .foregroundStyle(BovedaColors.textPrimary)
                .frame(maxWidth: .infinity, minHeight: 42)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.surfaceElevated)
                )
            }
            .buttonStyle(.plain)

            Button {
                Task {
                    await viewModel.clearDiagnostics()
                    didCopySummary = false
                }
            } label: {
                HStack(spacing: BovedaSpacing.xSmall) {
                    Image(systemName: "trash")
                    Text("Clear")
                }
                .font(BovedaTypography.subheadlineStrong)
                .foregroundStyle(BovedaColors.danger)
                .frame(minWidth: 96, minHeight: 42)
                .background(
                    RoundedRectangle(cornerRadius: BovedaRadius.medium, style: .continuous)
                        .fill(BovedaColors.danger.opacity(0.12))
                )
            }
            .buttonStyle(.plain)
            .disabled(viewModel.diagnostics.isEmpty)
        }
    }
}

private struct DiagnosticRowCard: View {
    let entry: RequestDiagnostic

    private var statusTone: BovedaBadge.Tone {
        guard let code = entry.statusCode else { return .danger }
        switch code {
        case 200..<300:
            return .success
        case 400..<500:
            return .warning
        default:
            return .danger
        }
    }

    var body: some View {
        BovedaCard(padding: BovedaSpacing.medium) {
            VStack(alignment: .leading, spacing: BovedaSpacing.xSmall) {
                HStack(spacing: BovedaSpacing.small) {
                    BovedaBadge(entry.method, tone: .accent, isMonospace: true)
                    BovedaBadge(
                        entry.statusCode.map(String.init) ?? "ERR",
                        tone: statusTone,
                        isMonospace: true
                    )
                    Spacer()
                    Text(String(format: "%.1f ms", entry.durationMilliseconds))
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textSecondary)
                }

                Text(entry.path)
                    .font(BovedaTypography.monoSubheadline)
                    .foregroundStyle(BovedaColors.textPrimary)
                    .textSelection(.enabled)

                HStack {
                    Text(entry.requestID.map { "req: \($0)" } ?? "req: —")
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textTertiary)
                        .textSelection(.enabled)

                    Spacer()

                    Text(entry.timestamp.formatted(date: .omitted, time: .standard))
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.textTertiary)
                }

                if let errorCode = entry.errorCode, !errorCode.isEmpty {
                    Text("code: \(errorCode)")
                        .font(BovedaTypography.monoCaption)
                        .foregroundStyle(BovedaColors.danger)
                }
            }
        }
    }
}

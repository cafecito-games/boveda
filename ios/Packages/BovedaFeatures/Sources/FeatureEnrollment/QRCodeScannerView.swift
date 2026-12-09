// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

#if os(iOS)
import AVFoundation
import BovedaDesign
import os
import SwiftUI
import UIKit

/// Camera-backed QR code scanner view using `AVCaptureSession` on iOS devices.
struct QRCodeScannerView: View {
    let isTorchEnabled: Bool
    let isPaused: Bool
    let onCodeScanned: @MainActor @Sendable (String) -> Void
    let onFallbackToPaste: () -> Void

    init(
        isTorchEnabled: Bool,
        isPaused: Bool = false,
        onCodeScanned: @escaping @MainActor @Sendable (String) -> Void,
        onFallbackToPaste: @escaping () -> Void
    ) {
        self.isTorchEnabled = isTorchEnabled
        self.isPaused = isPaused
        self.onCodeScanned = onCodeScanned
        self.onFallbackToPaste = onFallbackToPaste
    }

    @State private var authorizationStatus: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var isCameraAvailable: Bool = AVCaptureDevice.default(for: .video) != nil

    var body: some View {
        ZStack {
            if !isCameraAvailable {
                unavailableView(
                    title: "Camera unavailable",
                    message: "This device does not expose a camera. Paste the enrollment JSON payload instead."
                )
            } else {
                switch authorizationStatus {
                case .authorized:
                    QRCodeCameraPreview(
                        isTorchEnabled: isTorchEnabled,
                        isPaused: isPaused,
                        onCodeScanned: onCodeScanned
                    )
                    .overlay(viewfinderOverlay)
                case .notDetermined:
                    BovedaLoadingView("Requesting camera access…")
                        .task {
                            let granted = await AVCaptureDevice.requestAccess(for: .video)
                            authorizationStatus = granted ? .authorized : .denied
                        }
                case .denied, .restricted:
                    unavailableView(
                        title: "Camera permission required",
                        message: "Allow camera access in Settings to scan QR codes, or paste the payload manually."
                    )
                @unknown default:
                    unavailableView(
                        title: "Camera unavailable",
                        message: "Paste the enrollment JSON payload to continue."
                    )
                }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: BovedaRadius.sheet, style: .continuous))
    }

    private var viewfinderOverlay: some View {
        RoundedRectangle(cornerRadius: BovedaRadius.sheet, style: .continuous)
            .strokeBorder(BovedaColors.accent.opacity(0.85), lineWidth: 3)
            .padding(BovedaSpacing.small)
    }

    private func unavailableView(title: String, message: String) -> some View {
        VStack(spacing: BovedaSpacing.medium) {
            Image(systemName: "qrcode.viewfinder")
                .font(.system(size: 40, weight: .light))
                .foregroundStyle(BovedaColors.textTertiary)

            Text(title)
                .font(BovedaTypography.headline)
                .foregroundStyle(BovedaColors.textPrimary)

            Text(message)
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textSecondary)
                .multilineTextAlignment(.center)

            Button("Paste Enrollment JSON", action: onFallbackToPaste)
                .font(BovedaTypography.subheadlineStrong)
                .foregroundStyle(BovedaColors.accent)
        }
        .padding(BovedaSpacing.xLarge)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(BovedaColors.groundDeep)
    }
}

private struct QRCodeCameraPreview: UIViewRepresentable {
    let isTorchEnabled: Bool
    let isPaused: Bool
    let onCodeScanned: @MainActor @Sendable (String) -> Void

    func makeCoordinator() -> QRScannerCoordinator {
        QRScannerCoordinator(onCodeScanned: onCodeScanned)
    }

    func makeUIView(context: Context) -> PreviewContainerView {
        let view = PreviewContainerView()
        context.coordinator.updatePaused(isPaused)
        context.coordinator.configure(in: view)
        return view
    }

    func updateUIView(_ uiView: PreviewContainerView, context: Context) {
        context.coordinator.updatePaused(isPaused)
        context.coordinator.updateTorch(enabled: isTorchEnabled)
    }

    static func dismantleUIView(_ uiView: PreviewContainerView, coordinator: QRScannerCoordinator) {
        coordinator.stopSession()
    }
}

private final class PreviewContainerView: UIView {
    override static var layerClass: AnyClass {
        AVCaptureVideoPreviewLayer.self
    }

    var previewLayer: AVCaptureVideoPreviewLayer {
        guard let preview = layer as? AVCaptureVideoPreviewLayer else {
            return AVCaptureVideoPreviewLayer()
        }
        return preview
    }
}

private nonisolated final class QRScannerCoordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate,
    @unchecked Sendable {
    private let session = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "games.cafecito.boveda.qrscanner")
    private let onCodeScanned: @MainActor @Sendable (String) -> Void
    private let pausedState = OSAllocatedUnfairLock(initialState: false)
    private var isConfigured = false

    init(onCodeScanned: @escaping @MainActor @Sendable (String) -> Void) {
        self.onCodeScanned = onCodeScanned
        super.init()
    }

    func updatePaused(_ paused: Bool) {
        pausedState.withLock { $0 = paused }
    }

    @MainActor
    func configure(in containerView: PreviewContainerView) {
        containerView.previewLayer.session = session
        containerView.previewLayer.videoGravity = .resizeAspectFill

        sessionQueue.async { [weak self] in
            self?.setupAndStartSession()
        }
    }

    func updateTorch(enabled: Bool) {
        sessionQueue.async {
            guard let device = AVCaptureDevice.default(for: .video), device.hasTorch else {
                return
            }
            do {
                try device.lockForConfiguration()
                device.torchMode = enabled ? .on : .off
                device.unlockForConfiguration()
            } catch {
                // Torch toggle is best-effort and non-fatal.
            }
        }
    }

    func stopSession() {
        sessionQueue.async { [weak self] in
            guard let self, self.session.isRunning else {
                return
            }
            self.session.stopRunning()
        }
    }

    private func setupAndStartSession() {
        guard !isConfigured else {
            if !session.isRunning {
                session.startRunning()
            }
            return
        }

        guard
            let videoDevice = AVCaptureDevice.default(for: .video),
            let videoInput = try? AVCaptureDeviceInput(device: videoDevice),
            session.canAddInput(videoInput)
        else {
            return
        }

        session.beginConfiguration()
        session.addInput(videoInput)

        let metadataOutput = AVCaptureMetadataOutput()
        if session.canAddOutput(metadataOutput) {
            session.addOutput(metadataOutput)
            metadataOutput.setMetadataObjectsDelegate(self, queue: sessionQueue)
            metadataOutput.metadataObjectTypes = [.qr]
        }
        session.commitConfiguration()

        isConfigured = true
        session.startRunning()
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !pausedState.withLock({ $0 }) else {
            return
        }
        guard
            let readableObject = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
            readableObject.type == .qr,
            let payload = readableObject.stringValue,
            !payload.isEmpty
        else {
            return
        }

        let callback = onCodeScanned
        Task { @MainActor in
            callback(payload)
        }
    }
}
#else
import BovedaDesign
import SwiftUI

/// Non-iOS placeholder encouraging JSON payload paste when camera capture is unavailable.
struct QRCodeScannerView: View {
    let isTorchEnabled: Bool
    let isPaused: Bool
    let onCodeScanned: @MainActor @Sendable (String) -> Void
    let onFallbackToPaste: () -> Void

    init(
        isTorchEnabled: Bool,
        isPaused: Bool = false,
        onCodeScanned: @escaping @MainActor @Sendable (String) -> Void,
        onFallbackToPaste: @escaping () -> Void
    ) {
        self.isTorchEnabled = isTorchEnabled
        self.isPaused = isPaused
        self.onCodeScanned = onCodeScanned
        self.onFallbackToPaste = onFallbackToPaste
    }

    var body: some View {
        VStack(spacing: BovedaSpacing.medium) {
            Image(systemName: "qrcode.viewfinder")
                .font(.system(size: 40, weight: .light))
                .foregroundStyle(BovedaColors.textTertiary)

            Text("Camera scanning requires iOS")
                .font(BovedaTypography.headline)
                .foregroundStyle(BovedaColors.textPrimary)

            Text("Paste the JSON payload produced by boveda identity provision --qr to enroll.")
                .font(BovedaTypography.caption)
                .foregroundStyle(BovedaColors.textSecondary)
                .multilineTextAlignment(.center)

            Button("Paste Enrollment JSON", action: onFallbackToPaste)
                .font(BovedaTypography.subheadlineStrong)
                .foregroundStyle(BovedaColors.accent)
        }
        .padding(BovedaSpacing.xLarge)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(BovedaColors.groundDeep)
        .clipShape(RoundedRectangle(cornerRadius: BovedaRadius.sheet, style: .continuous))
    }
}
#endif

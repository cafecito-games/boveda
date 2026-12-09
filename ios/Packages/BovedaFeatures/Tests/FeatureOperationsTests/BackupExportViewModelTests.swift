// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureAdmin
import Foundation
import SwiftUI
import Testing

@Suite("BackupExportViewModel")
struct BackupExportViewModelTests {
    @Test("Backup export requires biometric authentication before calling repository")
    func backupExportRequiresBiometrics() async {
        let fixture = OperationsTestFixture()
        await fixture.fakeEnvironment.biometricGate.setErrorToThrow(.unauthorized())

        let viewModel = BackupExportViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )

        await #expect(throws: BovedaError.unauthorized()) {
            try await viewModel.exportEncryptedBackup()
        }

        let exportCount = await fixture.fakeEnvironment.backup.exportCount
        #expect(exportCount == 0)
        #expect(viewModel.exportedDocument == nil)
    }

    @Test("Backup export keeps encrypted bytes strictly in memory and clears on background")
    func backupExportInMemoryOnlyAndClears() async throws {
        let expectedPayload = Data("BOVEDA-ENCRYPTED-ARCHIVE-BYTES-V1".utf8)
        let fixture = OperationsTestFixture()
        await fixture.fakeEnvironment.backup.setBackupData(expectedPayload)

        let documentsDirectory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        let filesBefore = documentsDirectory.flatMap {
            try? FileManager.default.contentsOfDirectory(atPath: $0.path)
        } ?? []

        let fixedDate = Date(timeIntervalSince1970: 1_768_478_400)
        let viewModel = BackupExportViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext,
            nowProvider: { fixedDate }
        )

        let document = try await viewModel.exportEncryptedBackup()

        let exportCount = await fixture.fakeEnvironment.backup.exportCount
        let biometricReasons = await fixture.fakeEnvironment.biometricGate.recordedReasons
        #expect(exportCount == 1)
        #expect(biometricReasons.count == 1)
        #expect(document.data == expectedPayload)
        #expect(document.filename.hasPrefix("boveda-backup-"))
        #expect(document.filename.hasSuffix(".enc"))
        #expect(viewModel.exportedDocument == document)

        let filesAfter = documentsDirectory.flatMap {
            try? FileManager.default.contentsOfDirectory(atPath: $0.path)
        } ?? []
        #expect(filesAfter == filesBefore)

        viewModel.handleScenePhaseChange(.background)
        #expect(viewModel.exportedDocument == nil)
        #expect(viewModel.exportedAt == nil)
    }

    @Test("AdminDestination deliberately excludes rekey and restore")
    func adminDestinationsExcludeRekeyAndRestore() {
        let names = AdminDestination.allCases.map { String(describing: $0).lowercased() }
        #expect(!names.contains(where: { $0.contains("rekey") }))
        #expect(!names.contains(where: { $0.contains("restore") }))
        #expect(AdminDestination.allCases.count == 5)
    }
}

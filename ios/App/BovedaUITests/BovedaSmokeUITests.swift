// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import XCTest

/// Deterministic end-to-end UI smoke test covering QR JSON enrollment, browsing seeded secrets,
/// and biometric-gated reveal in the iOS app.
final class BovedaSmokeUITests: XCTestCase {
    private static let enrollmentPayloadJSON =
        "{\"v\":1,\"url\":\"https://boveda.example.ts.net\",\"identity_id\":\"boveda-ios-iphone\","
        + "\"client_id\":\"boveda-ios-iphone\",\"client_secret\":\"bvd_cs_smoke_test_secret\","
        + "\"name\":\"Smoke Vault\"}"

    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    @MainActor
    func testEnrollBrowseAndRevealSmokeFlow() throws {
        let app = XCUIApplication()
        app.launchArguments = ["--ui-testing"]
        app.launch()

        completePasteEnrollment(in: app)
        openSeededSecretAndReveal(in: app)
    }

    @MainActor
    private func completePasteEnrollment(in app: XCUIApplication) {
        let pasteButton = app.buttons["enroll-paste-button"]
        XCTAssertTrue(
            pasteButton.waitForExistence(timeout: 15),
            "Expected enrollment paste fallback button on initial launch."
        )
        pasteButton.tap()

        let pasteInput = app.textViews["enroll-paste-input"]
        XCTAssertTrue(
            pasteInput.waitForExistence(timeout: 10),
            "Expected enrollment JSON editor sheet to appear."
        )
        pasteInput.tap()
        pasteInput.typeText(Self.enrollmentPayloadJSON)

        let submitButton = app.buttons["enroll-paste-submit-button"]
        XCTAssertTrue(submitButton.waitForExistence(timeout: 5))
        submitButton.tap()

        let confirmButton = app.buttons["enroll-confirm-button"]
        XCTAssertTrue(
            confirmButton.waitForExistence(timeout: 10),
            "Expected enrollment confirmation screen after verifying payload."
        )
        confirmButton.tap()
    }

    @MainActor
    private func openSeededSecretAndReveal(in app: XCUIApplication) {
        let secretRow = app.buttons["browse-secret-row-DATABASE_URL"]
        XCTAssertTrue(
            secretRow.waitForExistence(timeout: 15),
            "Expected Browse screen to display seeded DATABASE_URL secret row."
        )
        secretRow.tap()

        let maskedPlaceholder = app.staticTexts["secret-masked-placeholder"]
        XCTAssertTrue(
            maskedPlaceholder.waitForExistence(timeout: 10),
            "Expected secret detail to start in masked state."
        )

        let revealButton = app.buttons["secret-reveal-button"]
        XCTAssertTrue(revealButton.waitForExistence(timeout: 5))
        revealButton.tap()

        let revealedValue = app.staticTexts["secret-revealed-value"]
        XCTAssertTrue(
            revealedValue.waitForExistence(timeout: 10),
            "Expected revealed plaintext secret value after biometric reveal."
        )
        XCTAssertEqual(
            revealedValue.label,
            "postgres://boveda:smoke-test-secret@db.internal:5432/db"
        )
    }
}

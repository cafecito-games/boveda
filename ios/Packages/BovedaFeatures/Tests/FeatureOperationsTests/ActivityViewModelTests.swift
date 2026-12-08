// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureActivity
import Foundation
import Testing

@Suite("ActivityViewModel")
struct ActivityViewModelTests {
    @Test("Builds audit query from filter fields and time range presets")
    func buildsAuditQueryFromFilters() {
        let referenceDate = Date(timeIntervalSince1970: 1_768_478_400)
        let fixture = OperationsTestFixture()
        let viewModel = ActivityViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext,
            nowProvider: { referenceDate }
        )

        viewModel.identityFilter = "ci-github-actions"
        viewModel.actionFilter = "secret.delete"
        viewModel.projectFilter = "platform"
        viewModel.environmentFilter = "prod"
        viewModel.outcomeFilter = "denied"
        viewModel.timeRange = .last24Hours

        let query = viewModel.buildQuery()

        #expect(query.actor == "ci-github-actions")
        #expect(query.action == "secret.delete")
        #expect(query.project == "platform")
        #expect(query.outcome == "denied")
        #expect(query.since == referenceDate.addingTimeInterval(-86_400))
        #expect(query.until == referenceDate)
        #expect(viewModel.activeFilterCount == 6)
    }

    @Test("Groups audit events by calendar day newest first")
    func groupsEventsByCalendarDay() async {
        var utcCalendar = Calendar(identifier: .gregorian)
        utcCalendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .gmt
        let referenceDate = Date(timeIntervalSince1970: 1_768_478_400) // 2026-01-15T12:00:00Z
        let events = [
            makeEvent(id: "aud_1", timestamp: referenceDate.addingTimeInterval(-3_600), environment: "prod"),
            makeEvent(id: "aud_2", timestamp: referenceDate.addingTimeInterval(-90_000), environment: "staging"),
            makeEvent(id: "aud_3", timestamp: referenceDate.addingTimeInterval(-600), environment: "prod"),
        ]

        let fakeEnv = BovedaFakeEnvironment(audit: InMemoryAuditRepository(initialEvents: events))
        let fixture = OperationsTestFixture(fakeEnvironment: fakeEnv)
        let viewModel = ActivityViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext,
            calendar: utcCalendar,
            nowProvider: { referenceDate }
        )

        await viewModel.loadEvents()

        #expect(viewModel.dayGroups.count == 2)
        #expect(viewModel.dayGroups[0].title == "TODAY")
        #expect(viewModel.dayGroups[0].events.map(\.id) == ["aud_3", "aud_1"])
        #expect(viewModel.dayGroups[1].title == "YESTERDAY")
        #expect(viewModel.dayGroups[1].events.map(\.id) == ["aud_2"])

        viewModel.environmentFilter = "staging"
        await viewModel.loadEvents()
        #expect(viewModel.events.map(\.id) == ["aud_2"])
    }

    private func makeEvent(id: String, timestamp: Date, environment: String) -> AuditEvent {
        AuditEvent(
            id: id,
            timestamp: timestamp,
            actorID: "boveda-ios-iphone",
            listener: "workload",
            action: "secret.read",
            project: "platform",
            environment: environment,
            path: "/services/auth",
            secretName: "db_password",
            outcome: "allowed"
        )
    }

    @Test("Extracts safe audit detail metadata and never exposes secret values")
    func extractsSafeAuditDetailFields() async {
        let referenceDate = Date(timeIntervalSince1970: 1_768_478_400)
        let event = AuditEvent(
            id: "aud_meta_01",
            timestamp: referenceDate,
            requestID: "req_abc123",
            actorID: "ci-deploy",
            actorName: "CI Deploy",
            authMethod: "oidc",
            listener: "workload",
            sourceIP: "100.84.12.7",
            action: "secret.put",
            project: "platform",
            environment: "prod",
            path: "/database",
            secretName: "DB_PASSWORD",
            outcome: "allowed",
            detail: "version=6->7 bytes=24 sha256=b38c71e04fa2d119"
        )
        let snapshot = AuditEventDetailSnapshot(event: event)

        #expect(snapshot.actionBadgeLabel == "WRITE")
        #expect(snapshot.resourceTitle == "/database/DB_PASSWORD")
        #expect(snapshot.versionChange == "6->7")
        #expect(snapshot.byteLength == "24")
        #expect(snapshot.sha256Digest == "b38c71e04fa2d119")

        let fixture = OperationsTestFixture()
        let viewModel = ActivityViewModel(dependencies: fixture.dependencies, appContext: fixture.appContext)
        await viewModel.copyEventJSON(event)

        let copiedTexts = await fixture.fakeEnvironment.clipboard.textCopies
        #expect(copiedTexts.count == 1)
        #expect(copiedTexts[0].contains("req_abc123"))
        #expect(copiedTexts[0].contains("b38c71e04fa2d119"))
    }

    @Test("Surfaces exact 403 policy denial reason and offline state")
    func surfacesPolicyDenialReasonAndOffline() async {
        let fixture = OperationsTestFixture()
        let expectedReason = "identity is restricted to private listener (network_scope=private_only)"
        await fixture.fakeEnvironment.audit.setNextError(.forbidden(reason: expectedReason))

        let viewModel = ActivityViewModel(dependencies: fixture.dependencies, appContext: fixture.appContext)
        await viewModel.loadEvents()

        #expect(viewModel.policyDeniedReason == expectedReason)
        #expect(viewModel.isOffline == false)

        await fixture.fakeEnvironment.audit.setNextError(.networkUnavailable)
        await viewModel.loadEvents()

        #expect(viewModel.isOffline == true)
        #expect(fixture.appContext.isOffline == true)
    }
}

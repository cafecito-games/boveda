// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import BovedaTestSupport
import FeatureAdmin
import Foundation
import Testing

@Suite("PolicyToolsViewModel")
struct PolicyToolsViewModelTests {
    @Test("Runs policy check dry-run and surfaces evaluator reason and trace")
    func runsPolicyCheckAndSurfacesTrace() async {
        let fixture = OperationsTestFixture()
        let denyRule = PolicyRule(
            effect: .deny,
            projects: ["*"],
            environments: ["prod"],
            paths: ["/billing/**"],
            actions: ["write"]
        )
        await fixture.fakeEnvironment.policy.setPolicyCheckResult(
            PolicyCheckResult(
                allowed: false,
                reason: "identity is denied write on /billing/** in prod",
                trace: PolicyEvaluationTrace(deniedByRule: denyRule)
            )
        )

        let viewModel = PolicyToolsViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )
        viewModel.identityID = "ci-github-actions"
        viewModel.action = "write"
        viewModel.project = "platform"
        viewModel.environment = "prod"
        viewModel.pathText = "billing/stripe_key"
        viewModel.listener = "workload"
        viewModel.sourceIP = "100.64.0.10"

        await viewModel.runPolicyCheck()

        let sentRequest = await fixture.fakeEnvironment.policy.lastPolicyRequest
        #expect(sentRequest?.identityID == "ci-github-actions")
        #expect(sentRequest?.action == "write")
        #expect(sentRequest?.path == SecretPath("/billing/stripe_key"))
        #expect(sentRequest?.listener == "workload")
        #expect(sentRequest?.sourceIP == "100.64.0.10")

        #expect(viewModel.policyResult?.allowed == false)
        #expect(viewModel.policyResult?.reason == "identity is denied write on /billing/** in prod")
        #expect(viewModel.policyResult?.deniedByRule == denyRule)
    }

    @Test("Runs OIDC claim simulation with typed JSON values and renders checks")
    func runsOIDCSimulation() async {
        let fixture = OperationsTestFixture()
        await fixture.fakeEnvironment.policy.setOIDCSimulateResult(
            OIDCSimulateResult(
                allowed: false,
                checks: [
                    OIDCCheckResult(
                        name: "iss",
                        passed: true,
                        expected: "https://token.actions.githubusercontent.com",
                        actual: "https://token.actions.githubusercontent.com"
                    ),
                    OIDCCheckResult(
                        name: "repository",
                        passed: false,
                        expected: "cafecito-games/boveda",
                        actual: "other-org/repo",
                        detail: "repository claim did not match"
                    ),
                ]
            )
        )

        let viewModel = PolicyToolsViewModel(
            dependencies: fixture.dependencies,
            appContext: fixture.appContext
        )
        viewModel.oidcIdentityID = "ci-github-actions"
        viewModel.claimEntries = [
            OIDCClaimEntry(key: "iss", value: "https://token.actions.githubusercontent.com"),
            OIDCClaimEntry(key: "repository", value: "other-org/repo"),
            OIDCClaimEntry(key: "ref_protected", value: "true"),
        ]

        await viewModel.runOIDCSimulation()

        let sentRequest = await fixture.fakeEnvironment.policy.lastOIDCRequest
        #expect(sentRequest?.identityID == "ci-github-actions")
        #expect(sentRequest?.claims?["repository"] == .string("other-org/repo"))
        #expect(sentRequest?.claims?["ref_protected"] == .bool(true))

        #expect(viewModel.oidcResult?.allowed == false)
        #expect(viewModel.oidcResult?.checks.count == 2)
        #expect(viewModel.oidcResult?.checks[1].passed == false)
    }
}

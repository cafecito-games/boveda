// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

@testable import BovedaAPI
import BovedaCore
import Foundation
import HTTPTypes
import OpenAPIRuntime
import os
import Testing

@Suite("Auth Retry and Server Detail Preservation Tests")
struct AuthRetryAndErrorTests {
    @Test("universalLogin never retries 403 forbidden and preserves exact server detail")
    func universalLoginNeverRetriesForbiddenAndPreservesDetail() async throws {
        let reason = "forbidden: identity is restricted to private listener (network_scope=private_only)"
        let mockTransport = MockClientTransport { _, _, _, _ in
            (
                HTTPResponse(status: .forbidden, headerFields: [.contentType: "application/json"]),
                HTTPBody(#"{"code":"forbidden","error":"\#(reason)","request_id":"req_scope"}"#)
            )
        }

        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            transport: BovedaTransport(underlying: mockTransport),
            retryPolicy: .default
        )

        await #expect(throws: BovedaError.forbidden(reason: reason)) {
            _ = try await client.universalLogin(
                clientID: "christian-iphone",
                clientSecret: ClientSecret("bvd_cs_test_secret")
            )
        }
        #expect(mockTransport.callCount == 1)
    }

    @Test("universalLogin never retries 401 unauthorized and preserves exact server detail")
    func universalLoginNeverRetriesUnauthorizedAndPreservesDetail() async throws {
        let detail = "unauthorized: invalid client credentials"
        let mockTransport = MockClientTransport { _, _, _, _ in
            (
                HTTPResponse(status: .unauthorized, headerFields: [.contentType: "application/json"]),
                HTTPBody(#"{"code":"unauthorized","error":"\#(detail)","request_id":"req_unauth"}"#)
            )
        }

        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            transport: BovedaTransport(underlying: mockTransport),
            retryPolicy: .default
        )

        await #expect(throws: BovedaError.unauthorized(detail: detail)) {
            _ = try await client.universalLogin(
                clientID: "christian-iphone",
                clientSecret: ClientSecret("bvd_cs_expired_secret")
            )
        }
        #expect(mockTransport.callCount == 1)
    }

    @Test("universalLogin preserves Retry-After from 429 response without retrying")
    func universalLoginPreservesRetryAfterWithoutRetrying() async throws {
        let mockTransport = MockClientTransport { _, _, _, _ in
            (
                HTTPResponse(
                    status: .tooManyRequests,
                    headerFields: [.contentType: "application/json", .retryAfter: "42"]
                ),
                HTTPBody(#"{"code":"rate_limited","error":"rate limit exceeded","request_id":"req_rl"}"#)
            )
        }

        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            transport: BovedaTransport(underlying: mockTransport),
            retryPolicy: .default
        )

        await #expect(throws: BovedaError.rateLimited(retryAfter: 42)) {
            _ = try await client.universalLogin(
                clientID: "christian-iphone",
                clientSecret: ClientSecret("bvd_cs_test_secret")
            )
        }
        #expect(mockTransport.callCount == 1)
    }

    @Test("RetryMiddleware never retries 429 on auth endpoints or zero-second Retry-After rapid-fire")
    func retryMiddlewareProtectsAuthEndpointsAndRespectsBackoffFloor() async throws {
        let sleepDurationsLock = OSAllocatedUnfairLock(initialState: [Duration]())
        let middleware = RetryMiddleware(
            policy: .default,
            sleep: { duration in
                sleepDurationsLock.withLock { $0.append(duration) }
            },
            randomUnit: { 0.0 }
        )

        let authAttempts = OSAllocatedUnfairLock(initialState: 0)
        let (authResponse, _) = try await middleware.intercept(
            HTTPRequest(method: .get, scheme: "https", authority: "boveda.example.ts.net", path: "/v1/auth/whoami"),
            body: nil,
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            operationID: "whoami"
        ) { _, _, _ in
            authAttempts.withLock { $0 += 1 }
            return (
                HTTPResponse(status: .tooManyRequests, headerFields: [.retryAfter: "1"]),
                HTTPBody(#"{"code":"rate_limited","error":"rate limit exceeded"}"#)
            )
        }
        #expect(authResponse.status == .tooManyRequests)
        #expect(authAttempts.withLock { $0 } == 1)

        let healthAttempts = OSAllocatedUnfairLock(initialState: 0)
        let (healthResponse, _) = try await middleware.intercept(
            HTTPRequest(method: .get, scheme: "https", authority: "boveda.example.ts.net", path: "/v1/healthz"),
            body: nil,
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            operationID: "healthz"
        ) { _, _, _ in
            healthAttempts.withLock { $0 += 1 }
            return (
                HTTPResponse(status: .tooManyRequests, headerFields: [.retryAfter: "0"]),
                HTTPBody(#"{"code":"rate_limited","error":"rate limit exceeded"}"#)
            )
        }
        #expect(healthResponse.status == .tooManyRequests)
        #expect(healthAttempts.withLock { $0 } <= 3)

        let recordedDelays = sleepDurationsLock.withLock { $0 }
        #expect(!recordedDelays.isEmpty)
        for delay in recordedDelays {
            #expect(delay >= .seconds(1))
        }
        let totalSeconds = recordedDelays.reduce(0.0) { partial, duration in
            let components = duration.components
            return partial + Double(components.seconds) + Double(components.attoseconds) / 1e18
        }
        #expect(totalSeconds >= 4.0)
    }

    @Test("RetryMiddleware never retries permanent 4xx errors on idempotent GET requests")
    func retryMiddlewareNeverRetriesPermanentClientErrors() async throws {
        let middleware = RetryMiddleware(policy: .default, sleep: { _ in })

        for status: HTTPResponse.Status in [.badRequest, .unauthorized, .forbidden, .notFound] {
            let attempts = OSAllocatedUnfairLock(initialState: 0)
            let (response, _) = try await middleware.intercept(
                HTTPRequest(method: .get, scheme: "https", authority: "boveda.example.ts.net", path: "/v1/auth/whoami"),
                body: nil,
                baseURL: URL(string: "https://boveda.example.ts.net")!,
                operationID: "whoami"
            ) { _, _, _ in
                attempts.withLock { $0 += 1 }
                return (HTTPResponse(status: status), nil)
            }
            #expect(response.status == status)
            #expect(attempts.withLock { $0 } == 1)
        }
    }
}

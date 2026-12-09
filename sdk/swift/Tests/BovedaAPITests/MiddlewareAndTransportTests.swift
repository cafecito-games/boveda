// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

@testable import BovedaAPI
import BovedaCore
import BovedaTestSupport
import Foundation
import HTTPTypes
import OpenAPIRuntime
import os
import Testing

internal final class MockClientTransport: ClientTransport, Sendable {
    typealias Handler = @Sendable (HTTPRequest, HTTPBody?, URL, String) async throws -> (HTTPResponse, HTTPBody?)

    private let handler: Handler
    private let callCountLock = OSAllocatedUnfairLock(initialState: 0)

    internal init(handler: @escaping Handler) {
        self.handler = handler
    }

    internal var callCount: Int {
        callCountLock.withLock { $0 }
    }

    internal func send(
        _ request: HTTPRequest,
        body: HTTPBody?,
        baseURL: URL,
        operationID: String
    ) async throws -> (HTTPResponse, HTTPBody?) {
        callCountLock.withLock { $0 += 1 }
        return try await handler(request, body, baseURL, operationID)
    }
}

@Suite("Transport, Middleware, Conflict, and Policy Denial Tests")
struct MiddlewareAndTransportTests {
    @Test("Cancellation maps to a typed domain error")
    func cancellationMapsToTypedError() {
        #expect(BovedaErrorMapper.mapThrownError(CancellationError()) == .cancelled)
        #expect(BovedaErrorMapper.mapThrownError(URLError(.cancelled)) == .cancelled)
        #expect(BovedaErrorMapper.mapThrownError(URLError(.timedOut)) != .cancelled)
    }

    @Test("RetryMiddleware retries idempotent GET on 429 and 5xx with backoff and succeeds")
    func retriesIdempotentGetOnTransientStatus() async throws {
        let attemptsLock = OSAllocatedUnfairLock(initialState: 0)
        let sleepDurationsLock = OSAllocatedUnfairLock(initialState: [Duration]())

        let mockTransport = MockClientTransport { _, _, _, _ in
            let attempt = attemptsLock.withLock { count -> Int in
                count += 1
                return count
            }
            return Self.transientHealthResponse(forAttempt: attempt)
        }

        let retryMiddleware = RetryMiddleware(
            policy: BovedaRetryPolicy(
                maxRetries: 3,
                baseDelay: 0.25,
                maxDelay: 4.0,
                maxRetryAfter: 10.0,
                jitterFactor: 0
            ),
            sleep: { duration in
                sleepDurationsLock.withLock { $0.append(duration) }
            },
            randomUnit: { 0.5 }
        )

        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            transport: BovedaTransport(underlying: mockTransport),
            retryMiddleware: retryMiddleware
        )

        let health = try await client.healthz()
        #expect(health.status == "ok")
        #expect(mockTransport.callCount == 3)

        let delays = sleepDurationsLock.withLock { $0 }
        #expect(delays == [.seconds(2), .seconds(0.5)])
    }

    private static func transientHealthResponse(forAttempt attempt: Int) -> (HTTPResponse, HTTPBody?) {
        switch attempt {
        case 1:
            return (
                HTTPResponse(
                    status: .tooManyRequests,
                    headerFields: [.contentType: "application/json", .retryAfter: "2"]
                ),
                HTTPBody(#"{"code":"rate_limited","error":"slow down"}"#)
            )
        case 2:
            return (
                HTTPResponse(status: .serviceUnavailable, headerFields: [.contentType: "application/json"]),
                HTTPBody(#"{"code":"unavailable","error":"backend restarting"}"#)
            )
        default:
            return (
                HTTPResponse(status: .ok, headerFields: [.contentType: "application/json"]),
                HTTPBody(#"{"status":"ok","listener":"workload","version":"1.0.0"}"#)
            )
        }
    }

    @Test("RetryMiddleware NEVER retries non-idempotent write operations on 5xx or 429")
    func neverRetriesNonIdempotentWrites() async throws {
        let mockTransport = MockClientTransport { _, _, _, _ in
            (
                HTTPResponse(
                    status: .serviceUnavailable,
                    headerFields: [.contentType: "application/json"]
                ),
                HTTPBody(#"{"code":"unavailable","error":"storage unavailable"}"#)
            )
        }

        let retryMiddleware = RetryMiddleware(
            policy: BovedaRetryPolicy(maxRetries: 3, baseDelay: 0.1, maxDelay: 1.0),
            sleep: { _ in }
        )

        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            tokenProvider: FakeAuthSession(token: AccessToken("bvd_tok_write")),
            transport: BovedaTransport(underlying: mockTransport),
            retryMiddleware: retryMiddleware
        )

        await #expect(throws: BovedaError.serverUnavailable) {
            _ = try await client.putSecret(
                project: "platform",
                environment: "prod",
                name: "db_password",
                input: PutSecretInput(path: SecretPath("/app"), value: SecretValue(utf8: "v2"), expectedVersion: 1)
            )
        }
        #expect(mockTransport.callCount == 1)
    }

    @Test("409 version conflict is never retried and preserves server currentVersion")
    func conflictNeverRetriesAndPreservesCurrentVersion() async throws {
        let conflictJSON = #"{"code":"version_conflict","#
            + #""error":"version conflict: expected version 1, current version is 4","#
            + #""request_id":"req_conflict"}"#
        let mockTransport = MockClientTransport { _, _, _, _ in
            (
                HTTPResponse(status: .conflict, headerFields: [.contentType: "application/json"]),
                HTTPBody(conflictJSON)
            )
        }

        let retryMiddleware = RetryMiddleware(
            policy: BovedaRetryPolicy(maxRetries: 3, baseDelay: 0.1, maxDelay: 1.0),
            sleep: { _ in }
        )

        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            tokenProvider: FakeAuthSession(token: AccessToken("bvd_tok_conflict")),
            transport: BovedaTransport(underlying: mockTransport),
            retryMiddleware: retryMiddleware
        )

        await #expect(throws: BovedaError.conflict(currentVersion: 4)) {
            _ = try await client.putSecret(
                project: "platform",
                environment: "prod",
                name: "db_password",
                input: PutSecretInput(
                    path: SecretPath("/services/auth"),
                    value: SecretValue(utf8: "new"),
                    expectedVersion: 1
                )
            )
        }
        #expect(mockTransport.callCount == 1)
    }

    @Test("403 Forbidden preserves exact policy evaluator reason string")
    func policyDenialReasonPreserved() async throws {
        let reason = "identity is restricted to private listener (network_scope=private_only)"
        let mockTransport = MockClientTransport { _, _, _, _ in
            (
                HTTPResponse(
                    status: .forbidden,
                    headerFields: [.contentType: "application/json"]
                ),
                HTTPBody(#"{"code":"forbidden","error":"\#(reason)","request_id":"req_denied"}"#)
            )
        }

        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            tokenProvider: FakeAuthSession(token: AccessToken("bvd_tok_denied")),
            transport: BovedaTransport(underlying: mockTransport),
            retryPolicy: .disabled
        )

        await #expect(throws: BovedaError.forbidden(reason: reason)) {
            _ = try await client.getSecret(
                project: "platform",
                environment: "prod",
                path: SecretPath("/services/auth"),
                name: "db_password"
            )
        }
    }

    @Test("AuthenticationMiddleware skips public endpoints and attaches Bearer header on protected endpoints")
    func authenticationMiddlewareScoping() async throws {
        let capturedHeaders = OSAllocatedUnfairLock(initialState: [(operationID: String, authHeader: String?)]())
        let mockTransport = MockClientTransport { request, _, _, operationID in
            capturedHeaders.withLock {
                $0.append((operationID, request.headerFields[.authorization]))
            }
            if operationID == "healthz" {
                return (
                    HTTPResponse(status: .ok, headerFields: [.contentType: "application/json"]),
                    HTTPBody(#"{"status":"ok","listener":"workload"}"#)
                )
            }
            return (
                HTTPResponse(status: .ok, headerFields: [.contentType: "application/json"]),
                HTTPBody(#"{"projects":[]}"#)
            )
        }

        let tokenProvider = FakeAuthSession(token: AccessToken("bvd_tok_super_secret"))
        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            tokenProvider: tokenProvider,
            transport: BovedaTransport(underlying: mockTransport),
            retryPolicy: .disabled
        )

        _ = try await client.healthz()
        _ = try await client.listProjects()

        let entries = capturedHeaders.withLock { $0 }
        #expect(entries.count == 2)
        #expect(entries[0].operationID == "healthz")
        #expect(entries[0].authHeader == nil)
        #expect(entries[1].operationID == "listProjects")
        #expect(entries[1].authHeader == "Bearer bvd_tok_super_secret")
    }

    @Test("BovedaTransport captures X-Request-Id, strips query parameters, and records timing")
    func transportCapturesRequestIDAndDiagnostics() async throws {
        let diagnostics = InMemoryDiagnosticsRecorder()
        let fixedDate = Date(timeIntervalSince1970: 1_768_478_400)
        let mockTransport = MockClientTransport { _, _, _, _ in
            (
                HTTPResponse(
                    status: .ok,
                    headerFields: [
                        .contentType: "application/json",
                        HTTPField.Name("X-Request-Id")!: "req_diag_9876",
                    ]
                ),
                HTTPBody(#"{"project":"platform","environment":"prod","path":"/","folders":[]}"#)
            )
        }

        let transport = BovedaTransport(
            underlying: mockTransport,
            diagnostics: diagnostics,
            now: { fixedDate }
        )

        let client = RemoteBovedaClient(
            baseURL: URL(string: "https://boveda.example.ts.net")!,
            tokenProvider: FakeAuthSession(token: AccessToken("bvd_tok_never_logged")),
            transport: transport,
            retryPolicy: .disabled
        )

        _ = try await client.listFolders(
            project: "platform",
            environment: "prod",
            path: SecretPath("/services"),
            recursive: true
        )

        let recent = await diagnostics.recentDiagnostics(limit: 5)
        #expect(recent.count == 1)
        let entry = try #require(recent.first)
        #expect(entry.timestamp == fixedDate)
        #expect(entry.operationID == "listFolders")
        #expect(entry.method == "GET")
        #expect(entry.path == "/v1/projects/platform/envs/prod/folders")
        #expect(!entry.path.contains("?"))
        #expect(entry.statusCode == 200)
        #expect(entry.requestID == "req_diag_9876")
        #expect(entry.durationMilliseconds >= 0)
        #expect(entry.errorCode == nil)
        #expect(!String(describing: entry).contains("bvd_tok_never_logged"))
    }

    @Test("BovedaDateTranscoder decodes RFC3339 and RFC3339Nano timestamps from Go")
    func dateTranscoderDecodesGoTimestamps() throws {
        let transcoder = BovedaDateTranscoder()

        let wholeSecond = try transcoder.decode("2026-01-15T12:00:00Z")
        let nanoSecond = try transcoder.decode("2026-01-15T12:00:00.500000000Z")
        let shortFraction = try transcoder.decode("2026-01-15T12:00:00.5Z")

        #expect(abs(nanoSecond.timeIntervalSince(wholeSecond) - 0.5) < 0.0001)
        #expect(abs(shortFraction.timeIntervalSince(wholeSecond) - 0.5) < 0.0001)

        let encoded = try transcoder.encode(wholeSecond)
        #expect(encoded == "2026-01-15T12:00:00Z")
    }
}

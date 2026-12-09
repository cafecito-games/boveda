// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import HTTPTypes
import OpenAPIRuntime

/// `ClientMiddleware` that retries strictly idempotent read operations on `429`, `5xx`,
/// and transient network errors with exponential backoff and jitter.
///
/// Non-idempotent writes (`PUT`, `POST`, `PATCH`, `DELETE`) and conflict (`409`) responses
/// are never retried.
public struct RetryMiddleware: ClientMiddleware, Sendable {
    /// Read-only HTTP `GET` operations safe to retry on transient failures.
    public static let defaultIdempotentOperations: Set<String> = [
        "healthz",
        "readyz",
        "whoami",
        "listFolders",
        "listSecrets",
        "getSecret",
        "listSecretVersions",
        "getAdminStatus",
        "listProjects",
        "getProject",
        "listIdentities",
        "getIdentity",
        "queryAudit",
    ]

    /// Authentication operations that must never be retried on `429` rate-limit responses.
    public static let authOperations: Set<String> = [
        "universalLogin",
        "oidcLogin",
        "renewToken",
        "revokeToken",
        "whoami",
    ]

    private let policy: BovedaRetryPolicy
    private let idempotentOperations: Set<String>
    private let sleep: @Sendable (Duration) async throws -> Void
    private let randomUnit: @Sendable () -> Double
    private let now: @Sendable () -> Date

    public init(
        policy: BovedaRetryPolicy = .default,
        idempotentOperations: Set<String> = RetryMiddleware.defaultIdempotentOperations,
        sleep: @escaping @Sendable (Duration) async throws -> Void = { duration in
            try await Task.sleep(for: duration)
        },
        randomUnit: @escaping @Sendable () -> Double = { Double.random(in: 0...1) },
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.policy = policy
        self.idempotentOperations = idempotentOperations
        self.sleep = sleep
        self.randomUnit = randomUnit
        self.now = now
    }

    public func intercept(
        _ request: HTTPRequest,
        body: HTTPBody?,
        baseURL: URL,
        operationID: String,
        next: @Sendable (HTTPRequest, HTTPBody?, URL) async throws -> (HTTPResponse, HTTPBody?)
    ) async throws -> (HTTPResponse, HTTPBody?) {
        let isRetryableOperation = request.method == .get && idempotentOperations.contains(operationID)
        guard isRetryableOperation, policy.maxRetries > 0 else {
            return try await next(request, body, baseURL)
        }

        var retryAttempt = 0
        while true {
            try Task.checkCancellation()

            do {
                let (response, responseBody) = try await next(request, body, baseURL)
                guard Self.isRetryableStatusCode(response.status.code, operationID: operationID) else {
                    return (response, responseBody)
                }

                let retryAfter: TimeInterval?
                if response.status.code == 429 {
                    retryAfter = RetryAfterParser.parse(response.headerFields[.retryAfter], now: now())
                } else {
                    retryAfter = nil
                }

                guard let delay = policy.delay(
                    forRetryAttempt: retryAttempt,
                    retryAfter: retryAfter,
                    randomUnit: randomUnit
                ) else {
                    return (response, responseBody)
                }

                retryAttempt += 1
                try await sleep(delay)
            } catch {
                guard Self.isRetryableTransportError(error),
                    let delay = policy.delay(
                        forRetryAttempt: retryAttempt,
                        retryAfter: nil,
                        randomUnit: randomUnit
                    )
                else {
                    throw error
                }
                retryAttempt += 1
                try await sleep(delay)
            }
        }
    }

    private static func isRetryableStatusCode(_ statusCode: Int, operationID: String) -> Bool {
        if statusCode == 429 {
            return !authOperations.contains(operationID)
        }
        return (500...599).contains(statusCode)
    }

    private static func isRetryableTransportError(_ error: any Error) -> Bool {
        if let clientError = error as? ClientError {
            return isRetryableTransportError(clientError.underlyingError)
        }
        guard let urlError = error as? URLError else {
            return false
        }
        switch urlError.code {
        case .timedOut,
            .networkConnectionLost,
            .cannotConnectToHost,
            .cannotFindHost,
            .dnsLookupFailed:
            return true
        default:
            return false
        }
    }
}

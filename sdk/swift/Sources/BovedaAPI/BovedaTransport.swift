// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import HTTPTypes
import OpenAPIRuntime
import OpenAPIURLSession
import os

/// Task-local carrier propagating HTTP response headers (such as `Retry-After` on `429`)
/// from `BovedaTransport` to error mapping when generated OpenAPI error responses omit headers.
internal enum ResponseHeaderContext {
    internal final class Box: @unchecked Sendable {
        private let retryAfterLock = OSAllocatedUnfairLock<TimeInterval?>(initialState: nil)

        internal var retryAfter: TimeInterval? {
            get { retryAfterLock.withLock { $0 } }
            set { retryAfterLock.withLock { $0 = newValue } }
        }
    }

    @TaskLocal internal static var current: Box?
}

/// `ClientTransport` over `URLSession` (or an injected transport) that enforces ephemeral,
/// non-caching TLS 1.2+ connections and records `X-Request-Id`, HTTP status, and timing
/// into `DiagnosticsRecorder` without ever recording secret payloads or auth headers.
public final class BovedaTransport: ClientTransport, Sendable {
    private static let xRequestIDHeader = HTTPField.Name("X-Request-Id")!
    private static let requestIDFallbackHeader = HTTPField.Name("request_id")!

    private let underlying: any ClientTransport
    private let ownedSession: URLSession?
    private let diagnostics: (any DiagnosticsRecorder)?
    private let now: @Sendable () -> Date
    private let invalidated = OSAllocatedUnfairLock(initialState: false)

    /// Creates a transport backed by an ephemeral `URLSession`.
    public init(
        configuration: URLSessionConfiguration = BovedaTransport.makeDefaultConfiguration(),
        diagnostics: (any DiagnosticsRecorder)? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        let session = URLSession(configuration: configuration)
        self.ownedSession = session
        self.underlying = URLSessionTransport(configuration: URLSessionTransport.Configuration(session: session))
        self.diagnostics = diagnostics
        self.now = now
    }

    /// Creates a transport wrapping a caller-provided `URLSession`.
    public init(
        session: URLSession,
        diagnostics: (any DiagnosticsRecorder)? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.ownedSession = nil
        self.underlying = URLSessionTransport(configuration: URLSessionTransport.Configuration(session: session))
        self.diagnostics = diagnostics
        self.now = now
    }

    /// Creates a transport wrapping any `ClientTransport` (used for testing and custom pipelines).
    public init(
        underlying: any ClientTransport,
        diagnostics: (any DiagnosticsRecorder)? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.ownedSession = nil
        self.underlying = underlying
        self.diagnostics = diagnostics
        self.now = now
    }

    deinit {
        invalidate()
    }

    /// Ephemeral `URLSessionConfiguration` that never persists cookies or cached HTTP responses.
    public static func makeDefaultConfiguration(
        timeoutIntervalForRequest: TimeInterval = 30,
        timeoutIntervalForResource: TimeInterval = 60
    ) -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
        configuration.timeoutIntervalForRequest = timeoutIntervalForRequest
        configuration.timeoutIntervalForResource = timeoutIntervalForResource
        return configuration
    }

    /// Cancels pending tasks and invalidates the owned `URLSession`, if any.
    public func invalidate() {
        let shouldInvalidate = invalidated.withLock { alreadyInvalidated in
            if alreadyInvalidated {
                return false
            }
            alreadyInvalidated = true
            return true
        }
        if shouldInvalidate {
            ownedSession?.invalidateAndCancel()
        }
    }

    public func send(
        _ request: HTTPRequest,
        body: HTTPBody?,
        baseURL: URL,
        operationID: String
    ) async throws -> (HTTPResponse, HTTPBody?) {
        let clock = ContinuousClock()
        let start = clock.now
        let safePath = Self.sanitizedPath(from: request.path)
        let method = request.method.rawValue

        do {
            let (response, responseBody) = try await underlying.send(
                request,
                body: body,
                baseURL: baseURL,
                operationID: operationID
            )
            let elapsed = start.duration(to: clock.now)
            let timestamp = now()
            Self.captureResponseHeaders(from: response, at: timestamp)
            if let diagnostics {
                let record = RequestDiagnostic(
                    timestamp: timestamp,
                    operationID: operationID,
                    method: method,
                    path: safePath,
                    statusCode: response.status.code,
                    requestID: Self.extractRequestID(from: response.headerFields),
                    durationMilliseconds: Self.milliseconds(from: elapsed),
                    errorCode: response.status.code >= 400 ? "http_\(response.status.code)" : nil
                )
                await diagnostics.record(record)
            }
            return (response, responseBody)
        } catch {
            let elapsed = start.duration(to: clock.now)
            if let diagnostics {
                let record = RequestDiagnostic(
                    timestamp: now(),
                    operationID: operationID,
                    method: method,
                    path: safePath,
                    statusCode: nil,
                    requestID: nil,
                    durationMilliseconds: Self.milliseconds(from: elapsed),
                    errorCode: Self.safeErrorCode(for: error)
                )
                await diagnostics.record(record)
            }
            throw error
        }
    }

    private static func captureResponseHeaders(from response: HTTPResponse, at timestamp: Date) {
        guard let headerBox = ResponseHeaderContext.current else {
            return
        }
        if response.status.code == 429 {
            headerBox.retryAfter = RetryAfterParser.parse(response.headerFields[.retryAfter], now: timestamp)
        } else {
            headerBox.retryAfter = nil
        }
    }

    private static func extractRequestID(from headers: HTTPFields) -> String? {
        if let value = headers[xRequestIDHeader]?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
            return value
        }
        if let value = headers[requestIDFallbackHeader]?.trimmingCharacters(in: .whitespacesAndNewlines),
            !value.isEmpty {
            return value
        }
        return nil
    }

    private static func sanitizedPath(from rawPath: String?) -> String {
        guard let rawPath, !rawPath.isEmpty else {
            return "/"
        }
        if let queryIndex = rawPath.firstIndex(of: "?") {
            return String(rawPath[..<queryIndex])
        }
        return rawPath
    }

    private static func milliseconds(from duration: Duration) -> Double {
        let components = duration.components
        return Double(components.seconds) * 1_000.0 + Double(components.attoseconds) / 1_000_000_000_000_000.0
    }

    private static func safeErrorCode(for error: any Error) -> String {
        if let urlError = error as? URLError {
            if urlError.code == .cancelled {
                return "cancelled"
            }
            return "url_error_\(urlError.code.rawValue)"
        }
        if error is CancellationError {
            return "cancelled"
        }
        return "transport_error"
    }
}

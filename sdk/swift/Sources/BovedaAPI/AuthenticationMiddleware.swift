// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import BovedaCore
import Foundation
import HTTPTypes
import OpenAPIRuntime

/// `ClientMiddleware` that attaches `Authorization: Bearer <token>` from an `AuthTokenProvider`,
/// skipping public health and login endpoints.
public struct AuthenticationMiddleware: ClientMiddleware, Sendable {
    /// Operation IDs that do not require a bearer token.
    public static let publicOperations: Set<String> = [
        "healthz",
        "readyz",
        "universalLogin",
        "oidcLogin",
    ]

    private let tokenProvider: any AuthTokenProvider
    private let skippedOperations: Set<String>

    public init(
        tokenProvider: any AuthTokenProvider,
        skippedOperations: Set<String> = AuthenticationMiddleware.publicOperations
    ) {
        self.tokenProvider = tokenProvider
        self.skippedOperations = skippedOperations
    }

    public func intercept(
        _ request: HTTPRequest,
        body: HTTPBody?,
        baseURL: URL,
        operationID: String,
        next: @Sendable (HTTPRequest, HTTPBody?, URL) async throws -> (HTTPResponse, HTTPBody?)
    ) async throws -> (HTTPResponse, HTTPBody?) {
        guard !skippedOperations.contains(operationID), request.headerFields[.authorization] == nil else {
            return try await next(request, body, baseURL)
        }

        let token = try await tokenProvider.validAccessToken()
        var authenticated = request
        authenticated.headerFields[.authorization] = token.withRawValue { "Bearer \($0)" }
        return try await next(authenticated, body, baseURL)
    }
}

/// Internal middleware injecting a single explicit `AccessToken` for direct auth endpoint calls
/// (such as `renewToken`, `revokeToken`, and `whoami`) without re-entering `AuthTokenProvider`.
internal struct StaticBearerAuthMiddleware: ClientMiddleware, Sendable {
    private let token: AccessToken

    internal init(token: AccessToken) {
        self.token = token
    }

    internal func intercept(
        _ request: HTTPRequest,
        body: HTTPBody?,
        baseURL: URL,
        operationID: String,
        next: @Sendable (HTTPRequest, HTTPBody?, URL) async throws -> (HTTPResponse, HTTPBody?)
    ) async throws -> (HTTPResponse, HTTPBody?) {
        var authenticated = request
        authenticated.headerFields[.authorization] = token.withRawValue { "Bearer \($0)" }
        return try await next(authenticated, body, baseURL)
    }
}

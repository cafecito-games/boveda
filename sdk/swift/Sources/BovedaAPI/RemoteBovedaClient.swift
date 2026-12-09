// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import AdminClient
import BovedaCore
import Foundation
import OpenAPIRuntime
import WorkloadClient

/// Concrete Boveda API client backed by the generated `WorkloadClient` and `AdminClient`.
///
/// Conforms to every domain repository protocol and `AuthAPIProtocol`.
/// Destructive vault-wide `rekey` and `restore` endpoints are excluded at code generation time
/// and have no reachable code path.
public final class RemoteBovedaClient: Sendable {
    internal static let maxBackupBytes = 256 * 1024 * 1024

    internal let baseURL: URL
    internal let transport: BovedaTransport
    internal let configuration: OpenAPIRuntime.Configuration
    internal let workloadClient: WorkloadClient.Client
    internal let adminClient: AdminClient.Client
    internal let unauthenticatedWorkloadClient: WorkloadClient.Client
    internal let dateTranscoder: BovedaDateTranscoder

    /// Creates a `RemoteBovedaClient` targeting `baseURL`.
    public init(
        baseURL: URL,
        tokenProvider: (any AuthTokenProvider)? = nil,
        transport: BovedaTransport = BovedaTransport(),
        retryPolicy: BovedaRetryPolicy = .default,
        retryMiddleware: RetryMiddleware? = nil
    ) {
        let transcoder = BovedaDateTranscoder()
        let config = OpenAPIRuntime.Configuration(dateTranscoder: transcoder)
        let activeRetry = retryMiddleware ?? RetryMiddleware(policy: retryPolicy)

        var authenticatedMiddlewares: [any ClientMiddleware] = [activeRetry]
        if let tokenProvider {
            authenticatedMiddlewares.append(AuthenticationMiddleware(tokenProvider: tokenProvider))
        }

        self.baseURL = baseURL
        self.transport = transport
        self.configuration = config
        self.dateTranscoder = transcoder
        self.workloadClient = WorkloadClient.Client(
            serverURL: baseURL,
            configuration: config,
            transport: transport,
            middlewares: authenticatedMiddlewares
        )
        self.adminClient = AdminClient.Client(
            serverURL: baseURL,
            configuration: config,
            transport: transport,
            middlewares: authenticatedMiddlewares
        )
        self.unauthenticatedWorkloadClient = WorkloadClient.Client(
            serverURL: baseURL,
            configuration: config,
            transport: transport,
            middlewares: [activeRetry]
        )
    }

    internal func explicitTokenWorkloadClient(token: AccessToken) -> WorkloadClient.Client {
        WorkloadClient.Client(
            serverURL: baseURL,
            configuration: configuration,
            transport: transport,
            middlewares: [StaticBearerAuthMiddleware(token: token)]
        )
    }

    internal func perform<T>(_ operation: () async throws -> T) async throws -> T {
        do {
            return try await ResponseHeaderContext.$current.withValue(ResponseHeaderContext.Box()) {
                try await operation()
            }
        } catch {
            throw BovedaErrorMapper.mapThrownError(error)
        }
    }
}

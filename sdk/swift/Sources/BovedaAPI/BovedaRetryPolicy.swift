// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Retry and exponential backoff configuration for idempotent Boveda API requests.
public struct BovedaRetryPolicy: Sendable, Equatable {
    /// Maximum number of retry attempts after the initial request (`0` disables retries).
    public let maxRetries: Int
    /// Base backoff delay before the first retry.
    public let baseDelay: TimeInterval
    /// Maximum exponential backoff delay cap.
    public let maxDelay: TimeInterval
    /// Maximum `Retry-After` delay the client will honor before failing fast with `.rateLimited`.
    public let maxRetryAfter: TimeInterval
    /// Fractional jitter range in `0...1` applied symmetrically around the computed backoff delay.
    public let jitterFactor: Double

    /// Default retry policy: up to 2 retries with 2.0s base delay, 16s cap, and 25% jitter
    /// so transient transport/5xx failures cannot exhaust a 10/min rate-limit budget in seconds.
    public static let `default` = BovedaRetryPolicy(
        maxRetries: 2,
        baseDelay: 2.0,
        maxDelay: 16.0,
        maxRetryAfter: 30.0,
        jitterFactor: 0.25
    )

    /// Policy that performs no retries.
    public static let disabled = BovedaRetryPolicy(
        maxRetries: 0,
        baseDelay: 0,
        maxDelay: 0,
        maxRetryAfter: 0,
        jitterFactor: 0
    )

    public init(
        maxRetries: Int,
        baseDelay: TimeInterval,
        maxDelay: TimeInterval,
        maxRetryAfter: TimeInterval = 30.0,
        jitterFactor: Double = 0.25
    ) {
        self.maxRetries = max(0, maxRetries)
        self.baseDelay = max(0, baseDelay)
        self.maxDelay = max(self.baseDelay, maxDelay)
        self.maxRetryAfter = max(0, maxRetryAfter)
        self.jitterFactor = min(max(0, jitterFactor), 1)
    }

    internal func delay(
        forRetryAttempt retryAttempt: Int,
        retryAfter: TimeInterval?,
        randomUnit: () -> Double
    ) -> Duration? {
        guard retryAttempt >= 0, retryAttempt < maxRetries else {
            return nil
        }

        let exponential = min(maxDelay, baseDelay * pow(2.0, Double(retryAttempt)))
        let clampedUnit = min(max(0, randomUnit()), 1)
        let jitterOffset = (clampedUnit * 2.0 - 1.0) * exponential * jitterFactor
        let computed = min(maxDelay, max(0, exponential + jitterOffset))

        if let retryAfter {
            guard retryAfter <= maxRetryAfter else {
                return nil
            }
            return .seconds(max(retryAfter, computed))
        }

        return .seconds(computed)
    }
}

internal enum RetryAfterParser {
    internal static func parse(_ rawHeaderValue: String?, now: Date) -> TimeInterval? {
        guard let rawHeaderValue else {
            return nil
        }
        let trimmed = rawHeaderValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return nil
        }

        if let seconds = Double(trimmed), seconds.isFinite {
            return max(0, seconds)
        }

        for format in httpDateFormats {
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateFormat = format
            if let date = formatter.date(from: trimmed) {
                return max(0, date.timeIntervalSince(now))
            }
        }
        return nil
    }

    private static let httpDateFormats: [String] = [
        "EEE',' dd MMM yyyy HH':'mm':'ss zzz",
        "EEEE',' dd'-'MMM'-'yy HH':'mm':'ss zzz",
        "EEE MMM d HH':'mm':'ss yyyy",
    ]
}

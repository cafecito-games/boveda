// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"math"
	"sync"
	"time"
)

const (
	rateLimiterIdleTTL      = 5 * time.Minute
	rateLimiterSweepTrigger = 1024
)

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

type ipRateLimiter struct {
	mu              sync.Mutex
	capacity        float64
	refillPerSecond float64
	buckets         map[string]*tokenBucket
	now             func() time.Time
}

func newIPRateLimiter(rateLimitPerMinute int, nowFunc func() time.Time) *ipRateLimiter {
	if rateLimitPerMinute <= 0 {
		return nil
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	capacity := float64(rateLimitPerMinute)
	return &ipRateLimiter{
		capacity:        capacity,
		refillPerSecond: capacity / 60.0,
		buckets:         make(map[string]*tokenBucket),
		now:             nowFunc,
	}
}

func (limiter *ipRateLimiter) allow(clientKey string) (bool, int) {
	if limiter == nil {
		return true, 0
	}
	if clientKey == "" {
		clientKey = "unknown"
	}

	now := limiter.now()

	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	if len(limiter.buckets) > rateLimiterSweepTrigger {
		for key, bucket := range limiter.buckets {
			if now.Sub(bucket.lastRefill) > rateLimiterIdleTTL {
				delete(limiter.buckets, key)
			}
		}
	}

	bucket, exists := limiter.buckets[clientKey]
	if !exists {
		limiter.buckets[clientKey] = &tokenBucket{
			tokens:     limiter.capacity - 1.0,
			lastRefill: now,
		}
		return true, 0
	}

	elapsedSeconds := now.Sub(bucket.lastRefill).Seconds()
	if elapsedSeconds > 0 {
		bucket.tokens = min(limiter.capacity, bucket.tokens+elapsedSeconds*limiter.refillPerSecond)
		bucket.lastRefill = now
	}

	if bucket.tokens >= 1.0 {
		bucket.tokens -= 1.0
		return true, 0
	}

	missingTokens := 1.0 - bucket.tokens
	retryAfter := max(int(math.Ceil(missingTokens/limiter.refillPerSecond)), 1)
	return false, retryAfter
}

func (limiter *ipRateLimiter) trackedClients() int {
	if limiter == nil {
		return 0
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	return len(limiter.buckets)
}

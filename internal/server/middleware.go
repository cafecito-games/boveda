// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/cafecito-games/boveda/internal/model"
	"github.com/cafecito-games/boveda/internal/vault"
)

type contextKey string

const (
	contextKeyRequestID contextKey = "request_id"
	contextKeySourceIP  contextKey = "source_ip"

	maxRequestIDLength = 128
	requestIDByteLen   = 12
)

func requestIDFromContext(ctx context.Context) string {
	if value, ok := ctx.Value(contextKeyRequestID).(string); ok {
		return value
	}
	return ""
}

func sourceIPFromContext(ctx context.Context) string {
	if value, ok := ctx.Value(contextKeySourceIP).(string); ok {
		return value
	}
	return ""
}

func parseTrustedProxies(entries []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, rawEntry := range entries {
		trimmed := strings.TrimSpace(rawEntry)
		if trimmed == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(trimmed); err == nil {
			prefixes = append(prefixes, prefix)
			continue
		}
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy %q: %w", rawEntry, err)
		}
		unmapped := addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(unmapped, unmapped.BitLen()))
	}
	return prefixes, nil
}

func isTrustedProxyAddr(addr netip.Addr, trustedProxies []netip.Prefix) bool {
	if !addr.IsValid() || len(trustedProxies) == 0 {
		return false
	}
	unmapped := addr.Unmap()
	for _, prefix := range trustedProxies {
		if prefix.Contains(addr) || prefix.Contains(unmapped) {
			return true
		}
	}
	return false
}

func extractClientIP(request *http.Request, trustedProxies []netip.Prefix) string {
	peerAddr, peerValid := parseAddrFromRemoteAddr(request.RemoteAddr)
	if !peerValid {
		return ""
	}
	peerUnmapped := peerAddr.Unmap()

	if !isTrustedProxyAddr(peerUnmapped, trustedProxies) {
		return peerUnmapped.String()
	}

	if forwardedFor := strings.TrimSpace(request.Header.Get("X-Forwarded-For")); forwardedFor != "" {
		rawParts := strings.Split(forwardedFor, ",")
		var lastValid netip.Addr
		for index := len(rawParts) - 1; index >= 0; index-- {
			candidate, ok := parseAddrFromHeaderValue(rawParts[index])
			if !ok {
				continue
			}
			lastValid = candidate
			if !isTrustedProxyAddr(candidate, trustedProxies) {
				return candidate.String()
			}
		}
		if lastValid.IsValid() {
			return lastValid.String()
		}
	}

	if realIP := strings.TrimSpace(request.Header.Get("X-Real-IP")); realIP != "" {
		if candidate, ok := parseAddrFromHeaderValue(realIP); ok {
			return candidate.String()
		}
	}

	return peerUnmapped.String()
}

func parseAddrFromRemoteAddr(remoteAddr string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if addrPort, err := netip.ParseAddrPort(trimmed); err == nil {
		return addrPort.Addr().Unmap(), true
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err == nil {
		if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
			return addr.Unmap(), true
		}
	}
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap(), true
	}
	return netip.Addr{}, false
}

func parseAddrFromHeaderValue(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if addrPort, err := netip.ParseAddrPort(trimmed); err == nil {
		return addrPort.Addr().Unmap(), true
	}
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func (s *Server) wrapHandler(listener model.ListenerKind, next http.Handler) http.Handler {
	handler := next
	if s.config.Server.MaxBodyBytes > 0 {
		handler = maxBodyMiddleware(s.config.Server.MaxBodyBytes, handler)
	}
	if listener == model.ListenerWorkload && s.workloadLimiter != nil {
		handler = rateLimitMiddleware(s.workloadLimiter, handler)
	}
	handler = sourceIPMiddleware(s.trustedProxies, handler)
	handler = recoveryMiddleware(s.logger, handler)
	handler = requestIDMiddleware(handler)
	handler = securityHeadersMiddleware(handler)
	return handler
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		headers := writer.Header()
		headers.Set("Cache-Control", "no-store")
		headers.Set("X-Content-Type-Options", "nosniff")
		headers.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(writer, request)
	})
}

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestID := sanitizeIncomingRequestID(request.Header.Get("X-Request-Id"))
		if requestID == "" {
			requestID = generateRequestID()
		}
		writer.Header().Set("X-Request-Id", requestID)
		ctx := context.WithValue(request.Context(), contextKeyRequestID, requestID)
		next.ServeHTTP(writer, request.WithContext(ctx))
	})
}

func sourceIPMiddleware(trustedProxies []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		sourceIP := extractClientIP(request, trustedProxies)
		ctx := context.WithValue(request.Context(), contextKeySourceIP, sourceIP)
		next.ServeHTTP(writer, request.WithContext(ctx))
	})
}

func maxBodyMiddleware(maxBodyBytes int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Body != nil {
			request.Body = http.MaxBytesReader(writer, request.Body, maxBodyBytes)
		}
		next.ServeHTTP(writer, request)
	})
}

func rateLimitMiddleware(limiter *ipRateLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/healthz" || request.URL.Path == "/v1/readyz" {
			next.ServeHTTP(writer, request)
			return
		}
		sourceIP := sourceIPFromContext(request.Context())
		allowed, retryAfter := limiter.allow(sourceIP)
		if !allowed {
			writer.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSON(writer, http.StatusTooManyRequests, model.ErrorResponse{
				Error:     "rate limit exceeded",
				Code:      "rate_limited",
				RequestID: requestIDFromContext(request.Context()),
			})
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func recoveryMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				requestID := requestIDFromContext(request.Context())
				if logger != nil {
					logger.Error("panic recovered in HTTP handler",
						slog.String("request_id", requestID),
						slog.String("method", request.Method),
						slog.String("path", request.URL.Path),
					)
				}
				writeJSON(writer, http.StatusInternalServerError, model.ErrorResponse{
					Error:     "internal server error",
					Code:      "internal_error",
					RequestID: requestID,
				})
			}
		}()
		next.ServeHTTP(writer, request)
	})
}

func (s *Server) authenticateRequest(request *http.Request, listener model.ListenerKind) (*vault.Caller, error) {
	sourceIP := sourceIPFromContext(request.Context())
	requestID := requestIDFromContext(request.Context())

	authorizationHeader := strings.TrimSpace(request.Header.Get("Authorization"))
	if authorizationHeader != "" {
		scheme, rawToken, found := strings.Cut(authorizationHeader, " ")
		if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(rawToken) == "" {
			return nil, fmt.Errorf("%w: invalid Authorization header format", model.ErrUnauthorized)
		}
		caller, err := s.vault.AuthenticateBearer(request.Context(), strings.TrimSpace(rawToken), listener, sourceIP)
		if err != nil {
			return nil, err
		}
		caller.RequestID = requestID
		return caller, nil
	}

	if listener == model.ListenerAdmin && s.config.Auth.TailscaleWhoIs.Enabled {
		caller, err := s.vault.AuthenticateTailscale(request.Context(), request, listener, sourceIP)
		if err == nil {
			caller.RequestID = requestID
			return caller, nil
		}
		if errors.Is(err, model.ErrForbidden) {
			return nil, err
		}
	}

	return nil, fmt.Errorf("%w: missing bearer token", model.ErrUnauthorized)
}

func sanitizeIncomingRequestID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxRequestIDLength {
		return ""
	}
	for _, r := range trimmed {
		if r < 0x21 || r > 0x7e {
			return ""
		}
	}
	return trimmed
}

func generateRequestID() string {
	buffer := make([]byte, requestIDByteLen)
	if _, err := rand.Read(buffer); err != nil {
		return "req_fallback"
	}
	return "req_" + hex.EncodeToString(buffer)
}

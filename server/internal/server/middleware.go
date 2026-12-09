// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"

	"github.com/cafecito-games/boveda/server/internal/api"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

type contextKey string

const (
	contextKeyRequestID     contextKey = "request_id"
	contextKeySourceIP      contextKey = "source_ip"
	contextKeyTelemetryMeta contextKey = "telemetry_meta"

	maxRequestIDLength = 128
	requestIDByteLen   = 12
)

type requestTelemetryMeta struct {
	route      string
	actorID    string
	actorName  string
	authMethod string
	errorCode  string
}

func telemetryMetaFromContext(ctx context.Context) *requestTelemetryMeta {
	if value, ok := ctx.Value(contextKeyTelemetryMeta).(*requestTelemetryMeta); ok {
		return value
	}
	return nil
}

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
	// Authentication routes are public on both listeners and each attempt costs an
	// Argon2id derivation, so they carry a tighter limit layered over the general one.
	if s.authLimiter != nil {
		handler = s.rateLimitMiddleware(listener, s.authLimiter, isAuthRoute, handler)
	}
	if listenerLimiter := s.limiterFor(listener); listenerLimiter != nil {
		handler = s.rateLimitMiddleware(listener, listenerLimiter, nil, handler)
	}
	handler = recoveryMiddlewareWithTelemetry(listener, s.logger, s.telemetry, handler)
	handler = s.observabilityMiddleware(listener, handler)
	handler = sourceIPMiddleware(s.trustedProxies, handler)
	handler = requestIDMiddleware(handler)
	handler = securityHeadersMiddleware(handler)
	return handler
}

type responseCaptureWriter struct {
	http.ResponseWriter
	statusCode   int
	wroteHeader  bool
	bytesWritten int64
}

func (w *responseCaptureWriter) WriteHeader(statusCode int) {
	if !w.wroteHeader {
		w.statusCode = statusCode
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *responseCaptureWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.statusCode = http.StatusOK
		w.wroteHeader = true
	}
	written, err := w.ResponseWriter.Write(data)
	w.bytesWritten += int64(written)
	return written, err
}

func (w *responseCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (s *Server) inFlightCounter(listener model.ListenerKind) *atomic.Int64 {
	if listener == model.ListenerAdmin {
		return &s.adminInFlight
	}
	return &s.workloadInFlight
}

func (s *Server) observabilityMiddleware(listener model.ListenerKind, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		started := time.Now()

		ctx := s.telemetry.ExtractHTTP(request.Context(), request.Header)
		requestID := requestIDFromContext(ctx)
		sourceIP := sourceIPFromContext(ctx)

		meta := &requestTelemetryMeta{}
		ctx = context.WithValue(ctx, contextKeyTelemetryMeta, meta)
		ctx = api.WithErrorCodeRecorder(ctx, func(code string) {
			meta.errorCode = code
		})

		ctx, span := s.telemetry.StartSpan(ctx, request.Method, "http.server", observe.Attributes{
			"http.method": request.Method,
			"listener":    string(listener),
			"request_id":  requestID,
		})

		inFlightCounter := s.inFlightCounter(listener)
		currentInFlight := inFlightCounter.Add(1)
		s.telemetry.RecordGauge(ctx, "boveda.http.requests_in_flight", float64(currentInFlight), "", observe.Attributes{
			"listener": string(listener),
		})

		capture := &responseCaptureWriter{
			ResponseWriter: writer,
			statusCode:     http.StatusOK,
		}

		requestWithContext := request.WithContext(ctx)
		next.ServeHTTP(capture, requestWithContext)

		remainingInFlight := inFlightCounter.Add(-1)
		elapsed := time.Since(started)
		durationMs := float64(elapsed) / float64(time.Millisecond)
		statusCode := capture.statusCode
		statusClass := httpStatusClass(statusCode)
		route, spanName := normalizeRoutePattern(requestWithContext.Method, requestWithContext.Pattern)
		meta.route = route

		_ = span.SetName(spanName)
		_ = span.SetAttribute("http.route", route)
		_ = span.SetAttribute("http.status_code", int64(statusCode))
		_ = span.SetAttribute("http.response_bytes", capture.bytesWritten)
		if meta.actorID != "" {
			_ = span.SetAttribute("actor.id", meta.actorID)
		}
		if meta.authMethod != "" {
			_ = span.SetAttribute("auth.method", meta.authMethod)
		}
		if meta.errorCode != "" {
			_ = span.SetAttribute("error.code", meta.errorCode)
		}

		s.telemetry.RecordCounter(ctx, "boveda.http.requests", 1, observe.Attributes{
			"listener":     string(listener),
			"method":       request.Method,
			"route":        route,
			"status":       statusCode,
			"status_class": statusClass,
		})
		s.telemetry.RecordDuration(ctx, "boveda.http.request.duration_ms", elapsed, observe.Attributes{
			"listener":     string(listener),
			"method":       request.Method,
			"route":        route,
			"status_class": statusClass,
		})
		s.telemetry.RecordDistribution(ctx, "boveda.http.response_bytes", float64(capture.bytesWritten), observe.UnitByte, observe.Attributes{
			"listener": string(listener),
			"route":    route,
		})
		s.telemetry.RecordGauge(ctx, "boveda.http.requests_in_flight", float64(remainingInFlight), "", observe.Attributes{
			"listener": string(listener),
		})

		s.logHTTPRequest(ctx, listener, request.Method, route, statusCode, durationMs, capture.bytesWritten, requestID, sourceIP, meta)
		_ = span.End(telemetry.SpanStatusForHTTP(statusCode, request.Context().Err()))
	})
}

func (s *Server) logHTTPRequest(
	ctx context.Context,
	listener model.ListenerKind,
	method string,
	route string,
	statusCode int,
	durationMs float64,
	bytesOut int64,
	requestID string,
	sourceIP string,
	meta *requestTelemetryMeta,
) {
	if s.logger == nil {
		return
	}
	level := slog.LevelInfo
	switch {
	case statusCode >= http.StatusInternalServerError:
		level = slog.LevelError
	case statusCode == http.StatusTooManyRequests || statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden:
		level = slog.LevelWarn
	case (route == "/v1/healthz" || route == "/v1/readyz") && statusCode < http.StatusBadRequest:
		level = slog.LevelDebug
	}

	attrs := make([]slog.Attr, 0, 13)
	attrs = append(attrs,
		slog.String("listener", string(listener)),
		slog.String("method", method),
		slog.String("route", route),
		slog.Int("status", statusCode),
		slog.Float64("duration_ms", durationMs),
		slog.Int64("bytes_out", bytesOut),
		slog.String("request_id", requestID),
	)
	if sourceIP != "" {
		attrs = append(attrs, slog.String("source_ip", sourceIP))
	}
	if meta != nil {
		if meta.actorID != "" {
			attrs = append(attrs, slog.String("actor_id", meta.actorID))
		}
		if meta.actorName != "" {
			attrs = append(attrs, slog.String("actor_name", meta.actorName))
		}
		if meta.authMethod != "" {
			attrs = append(attrs, slog.String("auth_method", meta.authMethod))
		}
		if meta.errorCode != "" {
			attrs = append(attrs, slog.String("error_code", meta.errorCode))
		}
	}

	s.logger.LogAttrs(ctx, level, "http request", attrs...)
}

func normalizeRoutePattern(method, pattern string) (route, spanName string) {
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" {
		return "unmatched", method + " /unmatched"
	}
	if _, path, ok := strings.Cut(trimmed, " "); ok {
		return path, trimmed
	}
	return trimmed, method + " " + trimmed
}

func httpStatusClass(statusCode int) string {
	switch {
	case statusCode >= 500:
		return "5xx"
	case statusCode >= 400:
		return "4xx"
	case statusCode >= 300:
		return "3xx"
	case statusCode >= 200:
		return "2xx"
	default:
		return "1xx"
	}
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
		ctx = api.WithRequestID(ctx, requestID)
		next.ServeHTTP(writer, request.WithContext(ctx))
	})
}

func sourceIPMiddleware(trustedProxies []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		sourceIP := extractClientIP(request, trustedProxies)
		ctx := context.WithValue(request.Context(), contextKeySourceIP, sourceIP)
		ctx = api.WithSourceIP(ctx, sourceIP)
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

func (s *Server) limiterFor(listener model.ListenerKind) *ipRateLimiter {
	if listener == model.ListenerAdmin {
		return s.adminLimiter
	}
	return s.workloadLimiter
}

// authRoutePaths are the unauthenticated credential-verification routes, which are
// registered on both listeners.
var authRoutePaths = map[string]struct{}{
	"/v1/auth/universal/login": {},
	"/v1/auth/oidc/login":      {},
}

func isAuthRoute(request *http.Request) bool {
	_, matched := authRoutePaths[request.URL.Path]
	return matched
}

// rateLimitMiddleware applies limiter to every request, or only to those matching
// applies when it is non-nil.
func (s *Server) rateLimitMiddleware(
	listener model.ListenerKind,
	limiter *ipRateLimiter,
	applies func(*http.Request) bool,
	next http.Handler,
) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/healthz" || request.URL.Path == "/v1/readyz" {
			next.ServeHTTP(writer, request)
			return
		}
		if applies != nil && !applies(request) {
			next.ServeHTTP(writer, request)
			return
		}
		sourceIP := sourceIPFromContext(request.Context())
		allowed, retryAfter := limiter.allow(sourceIP)
		if !allowed {
			route := "unmatched"
			if meta := telemetryMetaFromContext(request.Context()); meta != nil {
				meta.errorCode = "rate_limited"
				if meta.route != "" {
					route = meta.route
				}
			}
			s.telemetry.RecordCounter(request.Context(), "boveda.http.rate_limited", 1, observe.Attributes{
				"listener": string(listener),
				"route":    route,
			})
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
	return recoveryMiddlewareWithTelemetry(model.ListenerWorkload, logger, nil, next)
}

func recoveryMiddlewareWithTelemetry(listener model.ListenerKind, logger *slog.Logger, tel *telemetry.Telemetry, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				ctx := request.Context()
				requestID := requestIDFromContext(ctx)
				route, _ := normalizeRoutePattern(request.Method, request.Pattern)
				if meta := telemetryMetaFromContext(ctx); meta != nil {
					meta.errorCode = "internal_error"
				}
				tel.RecordCounter(ctx, "boveda.http.panics", 1, observe.Attributes{
					"listener": string(listener),
					"route":    route,
				})
				// Never log or export the raw panic value because it may contain secret bytes.
				tel.CaptureError(ctx, errors.New("panic recovered in HTTP handler"), map[string]string{
					"component": "http_server",
					"listener":  string(listener),
					"method":    request.Method,
					"route":     route,
				}, "")
				if logger != nil {
					logger.ErrorContext(ctx, "panic recovered in HTTP handler",
						slog.String("request_id", requestID),
						slog.String("listener", string(listener)),
						slog.String("method", request.Method),
						slog.String("route", route),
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

var publicRoutePatterns = map[string]struct{}{
	"GET /v1/healthz":               {},
	"GET /v1/readyz":                {},
	"POST /v1/auth/universal/login": {},
	"POST /v1/auth/oidc/login":      {},
}

func (s *Server) authMiddleware(mux *http.ServeMux, listener model.ListenerKind, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, pattern := mux.Handler(request)
		if pattern == "" {
			next.ServeHTTP(writer, request)
			return
		}
		// Set Pattern on the outer request before any WithContext copy so
		// observabilityMiddleware always observes the low-cardinality route.
		request.Pattern = pattern
		if _, isPublic := publicRoutePatterns[pattern]; isPublic {
			next.ServeHTTP(writer, request)
			return
		}
		caller, err := s.authenticateRequest(request, listener)
		if err != nil {
			s.writeError(writer, request, err)
			return
		}
		ctx := api.WithCaller(request.Context(), caller)
		next.ServeHTTP(writer, request.WithContext(ctx))
	})
}

func (s *Server) authenticateRequest(request *http.Request, listener model.ListenerKind) (*vault.Caller, error) {
	if caller := api.CallerFromContext(request.Context()); caller != nil {
		return caller, nil
	}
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
		recordCallerTelemetryMeta(request.Context(), caller)
		return caller, nil
	}

	if listener == model.ListenerAdmin && s.config.Auth.TailscaleWhoIs.Enabled {
		caller, err := s.vault.AuthenticateTailscale(request.Context(), request, listener, sourceIP)
		if err == nil {
			caller.RequestID = requestID
			recordCallerTelemetryMeta(request.Context(), caller)
			return caller, nil
		}
		if errors.Is(err, model.ErrForbidden) {
			return nil, err
		}
	}

	return nil, fmt.Errorf("%w: missing bearer token", model.ErrUnauthorized)
}

func recordCallerTelemetryMeta(ctx context.Context, caller *vault.Caller) {
	meta := telemetryMetaFromContext(ctx)
	if meta == nil || caller == nil {
		return
	}
	meta.authMethod = caller.AuthMethod
	if caller.Identity != nil {
		meta.actorID = caller.Identity.ID
		meta.actorName = caller.Identity.Name
	}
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

func writeJSON(writer http.ResponseWriter, status int, payload any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusInternalServerError)
		_, _ = writer.Write([]byte(`{"error":"internal server error","code":"internal_error"}`))
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(encoded)
}

func (s *Server) writeError(writer http.ResponseWriter, request *http.Request, err error) {
	status, code := model.HTTPStatusForError(err)
	ctx := request.Context()
	requestID := requestIDFromContext(ctx)
	route, _ := normalizeRoutePattern(request.Method, request.Pattern)
	actorID := ""
	if meta := telemetryMetaFromContext(ctx); meta != nil {
		meta.errorCode = code
		actorID = meta.actorID
	}

	message := err.Error()
	if status >= http.StatusInternalServerError {
		message = "internal server error"
		s.telemetry.CaptureError(ctx, err, map[string]string{
			"component": "http_server",
			"method":    request.Method,
			"route":     route,
			"code":      code,
		}, actorID)
		if s.logger != nil {
			s.logger.ErrorContext(ctx, "HTTP handler internal error",
				slog.String("request_id", requestID),
				slog.String("method", request.Method),
				slog.String("route", route),
				slog.String("code", code),
				slog.String("error", telemetry.SanitizeText(err.Error())),
			)
		}
	}

	writeJSON(writer, status, model.ErrorResponse{
		Error:     message,
		Code:      code,
		RequestID: requestID,
	})
}

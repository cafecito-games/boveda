// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package telemetry

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	observe "github.com/cafecito-games/observe/sdk/go"
	"github.com/cafecito-games/observe/sdk/go/slogobserve"
)

// LevelTrace is the slog level below Debug that maps to Observe's trace level.
const LevelTrace = slog.LevelDebug - 4

var (
	bearerTokenPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	bovedaTokenPattern = regexp.MustCompile(`\bbvd_tok_[A-Za-z0-9._~+/=-]+`)
	bovedaSecPattern   = regexp.MustCompile(`\bbvd_sec_[A-Za-z0-9._~+/=-]+`)
)

// sensitiveAttributeKeys names structured log keys whose values must always be
// redacted so secret material can never leak into local or remote logs.
var sensitiveAttributeKeys = map[string]struct{}{
	"access_token":  {},
	"authorization": {},
	"client_secret": {},
	"dek":           {},
	"jwt":           {},
	"kek":           {},
	"new_kek":       {},
	"password":      {},
	"project_key":   {},
	"secret_key":    {},
	"secret_value":  {},
	"token":         {},
}

// LoggerOptions configures how structured logs are mirrored into Observe.
type LoggerOptions struct {
	ObserveLevel slog.Leveler
	AddSource    bool
	Attributes   observe.Attributes
}

// ParseSlogLevel parses a case-insensitive log level string ("trace", "debug",
// "info", "warn", "error"). Empty strings return fallback.
func ParseSlogLevel(raw string, fallback slog.Level) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return fallback, nil
	case "trace":
		return LevelTrace, nil
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return fallback, fmt.Errorf("invalid log level %q: must be trace, debug, info, warn, or error", raw)
	}
}

// ReplaceSensitiveAttr is a slog ReplaceAttr callback that redacts secret keys
// and bearer/Boveda token patterns from structured log attributes.
func ReplaceSensitiveAttr(_ []string, attr slog.Attr) slog.Attr {
	if isSensitiveKey(attr.Key) {
		return slog.String(attr.Key, "[REDACTED]")
	}
	resolved := attr.Value.Resolve()
	switch resolved.Kind() {
	case slog.KindString:
		return slog.String(attr.Key, SanitizeText(resolved.String()))
	case slog.KindAny:
		if errValue, ok := resolved.Any().(error); ok {
			return slog.String(attr.Key, SanitizeText(errValue.Error()))
		}
		return slog.Attr{Key: attr.Key, Value: resolved}
	default:
		return slog.Attr{Key: attr.Key, Value: resolved}
	}
}

// NewLogger builds a secret-safe structured logger that writes to localHandler
// and, when Telemetry is enabled, simultaneously streams records into Observe
// via slogobserve.NewTeeHandler with automatic trace/span correlation.
func (t *Telemetry) NewLogger(localHandler slog.Handler, options LoggerOptions) *slog.Logger {
	var handlers []slog.Handler
	if localHandler != nil {
		handlers = append(handlers, newRedactingHandler(localHandler, true))
	}
	if t.Enabled() {
		observeHandler := slogobserve.NewHandler(t.client, &slogobserve.HandlerOptions{
			Level:       options.ObserveLevel,
			AddSource:   options.AddSource,
			Attributes:  options.Attributes,
			ReplaceAttr: ReplaceSensitiveAttr,
			OnError:     t.noteProducerError,
		})
		// slogobserve.HandlerOptions.ReplaceAttr scrubs attributes; wrap only
		// to also sanitize record.Message before enqueue.
		handlers = append(handlers, newRedactingHandler(observeHandler, false))
	}
	if len(handlers) == 0 {
		return slog.New(slog.DiscardHandler)
	}
	if len(handlers) == 1 {
		return slog.New(handlers[0])
	}
	return slog.New(slogobserve.NewTeeHandler(handlers...))
}

// SanitizeText redacts raw bearer tokens, Boveda session tokens, and client
// secrets from arbitrary diagnostic strings.
func SanitizeText(raw string) string {
	if raw == "" {
		return ""
	}
	sanitized := bearerTokenPattern.ReplaceAllString(raw, "Bearer [REDACTED]")
	sanitized = bovedaTokenPattern.ReplaceAllString(sanitized, "[REDACTED]")
	sanitized = bovedaSecPattern.ReplaceAllString(sanitized, "[REDACTED]")
	return sanitized
}

type redactingHandler struct {
	inner       slog.Handler
	redactAttrs bool
}

func newRedactingHandler(inner slog.Handler, redactAttrs bool) slog.Handler {
	return &redactingHandler{inner: inner, redactAttrs: redactAttrs}
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, record slog.Record) error {
	clean := slog.NewRecord(record.Time, record.Level, SanitizeText(record.Message), record.PC)
	record.Attrs(func(attr slog.Attr) bool {
		if h.redactAttrs {
			clean.AddAttrs(sanitizeAttrRecursive(attr))
		} else {
			clean.AddAttrs(attr)
		}
		return true
	})
	return h.inner.Handle(ctx, clean)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if !h.redactAttrs {
		return &redactingHandler{inner: h.inner.WithAttrs(attrs), redactAttrs: false}
	}
	sanitized := make([]slog.Attr, len(attrs))
	for index, attr := range attrs {
		sanitized[index] = sanitizeAttrRecursive(attr)
	}
	return &redactingHandler{inner: h.inner.WithAttrs(sanitized), redactAttrs: true}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	return &redactingHandler{inner: h.inner.WithGroup(name), redactAttrs: h.redactAttrs}
}

func sanitizeAttrRecursive(attr slog.Attr) slog.Attr {
	resolved := attr.Value.Resolve()
	if resolved.Kind() == slog.KindGroup {
		members := resolved.Group()
		sanitizedMembers := make([]slog.Attr, len(members))
		for index, member := range members {
			sanitizedMembers[index] = sanitizeAttrRecursive(member)
		}
		return slog.Attr{Key: attr.Key, Value: slog.GroupValue(sanitizedMembers...)}
	}
	return ReplaceSensitiveAttr(nil, attr)
}

func isSensitiveKey(key string) bool {
	if key == "" {
		return false
	}
	_, found := sensitiveAttributeKeys[strings.ToLower(strings.TrimSpace(key))]
	return found
}

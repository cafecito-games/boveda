// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package telemetry

import (
	"context"
	"errors"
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

// NewLogger builds a secret-safe structured logger that writes to localHandler
// and, when Telemetry is enabled, simultaneously streams records into Observe
// via slogobserve with automatic trace/span correlation.
func (t *Telemetry) NewLogger(localHandler slog.Handler, options LoggerOptions) *slog.Logger {
	var handlers []slog.Handler
	if localHandler != nil {
		handlers = append(handlers, newSanitizingHandler(localHandler))
	}
	if t.Enabled() {
		observeHandler := slogobserve.NewHandler(t.client, &slogobserve.HandlerOptions{
			Level:      options.ObserveLevel,
			AddSource:  options.AddSource,
			Attributes: options.Attributes,
		})
		handlers = append(handlers, newSanitizingHandler(&nonFatalHandler{
			inner:     observeHandler,
			telemetry: t,
		}))
	}
	if len(handlers) == 0 {
		return slog.New(slog.DiscardHandler)
	}
	if len(handlers) == 1 {
		return slog.New(handlers[0])
	}
	return slog.New(&fanoutHandler{handlers: handlers})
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

type nonFatalHandler struct {
	inner     slog.Handler
	telemetry *Telemetry
}

func (h *nonFatalHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *nonFatalHandler) Handle(ctx context.Context, record slog.Record) error {
	if err := h.inner.Handle(ctx, record); err != nil {
		h.telemetry.noteProducerError(err)
	}
	return nil
}

func (h *nonFatalHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &nonFatalHandler{
		inner:     h.inner.WithAttrs(attrs),
		telemetry: h.telemetry,
	}
}

func (h *nonFatalHandler) WithGroup(name string) slog.Handler {
	return &nonFatalHandler{
		inner:     h.inner.WithGroup(name),
		telemetry: h.telemetry,
	}
}

type fanoutHandler struct {
	handlers []slog.Handler
}

func (h *fanoutHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, handler := range h.handlers {
		if handler.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (h *fanoutHandler) Handle(ctx context.Context, record slog.Record) error {
	var errs []error
	for _, handler := range h.handlers {
		if !handler.Enabled(ctx, record.Level) {
			continue
		}
		if err := handler.Handle(ctx, record.Clone()); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (h *fanoutHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cloned := make([]slog.Handler, len(h.handlers))
	for index, handler := range h.handlers {
		cloned[index] = handler.WithAttrs(attrs)
	}
	return &fanoutHandler{handlers: cloned}
}

func (h *fanoutHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	cloned := make([]slog.Handler, len(h.handlers))
	for index, handler := range h.handlers {
		cloned[index] = handler.WithGroup(name)
	}
	return &fanoutHandler{handlers: cloned}
}

type sanitizingHandler struct {
	inner slog.Handler
}

func newSanitizingHandler(inner slog.Handler) slog.Handler {
	return &sanitizingHandler{inner: inner}
}

func (h *sanitizingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *sanitizingHandler) Handle(ctx context.Context, record slog.Record) error {
	clean := slog.NewRecord(record.Time, record.Level, SanitizeText(record.Message), record.PC)
	record.Attrs(func(attr slog.Attr) bool {
		clean.AddAttrs(sanitizeAttr(attr))
		return true
	})
	return h.inner.Handle(ctx, clean)
}

func (h *sanitizingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	sanitized := make([]slog.Attr, len(attrs))
	for index, attr := range attrs {
		sanitized[index] = sanitizeAttr(attr)
	}
	return &sanitizingHandler{inner: h.inner.WithAttrs(sanitized)}
}

func (h *sanitizingHandler) WithGroup(name string) slog.Handler {
	return &sanitizingHandler{inner: h.inner.WithGroup(name)}
}

func sanitizeAttr(attr slog.Attr) slog.Attr {
	resolved := attr.Value.Resolve()
	if isSensitiveKey(attr.Key) {
		return slog.String(attr.Key, "[REDACTED]")
	}
	switch resolved.Kind() {
	case slog.KindGroup:
		members := resolved.Group()
		sanitizedMembers := make([]slog.Attr, len(members))
		for index, member := range members {
			sanitizedMembers[index] = sanitizeAttr(member)
		}
		return slog.Attr{Key: attr.Key, Value: slog.GroupValue(sanitizedMembers...)}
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

func isSensitiveKey(key string) bool {
	if key == "" {
		return false
	}
	_, found := sensitiveAttributeKeys[strings.ToLower(strings.TrimSpace(key))]
	return found
}

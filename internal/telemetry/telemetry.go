// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"

	"github.com/cafecito-games/boveda/internal/config"
)

const defaultMetricsInterval = 30 * time.Second

// Options customizes Telemetry construction.
type Options struct {
	DefaultService string
	DefaultRelease string
	HTTPClient     *http.Client
	// ErrorLogger receives permanent asynchronous Observe delivery errors.
	// It must write only to a local sink (such as stderr), never back into Observe.
	ErrorLogger *slog.Logger
}

// Telemetry coordinates the Observe producer SDK for metrics, structured logging,
// error capture, and distributed tracing. A nil *Telemetry or disabled instance
// acts as a safe no-op.
type Telemetry struct {
	client          *observe.Client
	errorLogger     *slog.Logger
	metricsInterval time.Duration
	droppedRecords  atomic.Uint64
}

// SpanHandle wraps an optional Observe span so callers can instrument paths
// unconditionally without nil checks when telemetry is disabled.
type SpanHandle struct {
	span *observe.Span
}

// SetAttribute records a structured attribute on the span if telemetry is active.
func (h SpanHandle) SetAttribute(key string, value any) {
	if h.span == nil {
		return
	}
	_ = h.span.SetAttribute(key, value)
}

// End finishes the span with status if telemetry is active.
func (h SpanHandle) End(status observe.SpanStatus) {
	if h.span == nil {
		return
	}
	_ = h.span.End(status)
}

// NewNoop returns a disabled Telemetry instance whose methods are safe no-ops.
func NewNoop() *Telemetry {
	return &Telemetry{
		metricsInterval: defaultMetricsInterval,
	}
}

// New builds a Telemetry provider from cfg. When cfg.Enabled is false, a no-op
// provider is returned without starting any background worker.
func New(cfg config.ObserveConfig, options Options) (*Telemetry, error) {
	cfg.ApplyDefaults()
	cfg.ResolveEnv()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	interval := cfg.MetricsInterval
	if interval <= 0 {
		interval = defaultMetricsInterval
	}
	if !cfg.Enabled {
		return &Telemetry{
			errorLogger:     options.ErrorLogger,
			metricsInterval: interval,
		}, nil
	}

	service := strings.TrimSpace(cfg.Service)
	if service == "" {
		service = strings.TrimSpace(options.DefaultService)
	}
	serverID := strings.TrimSpace(cfg.ServerID)
	if serverID == "" {
		if hostname, err := os.Hostname(); err == nil {
			serverID = strings.TrimSpace(hostname)
		}
	}
	release := strings.TrimSpace(cfg.Release)
	if release == "" {
		release = strings.TrimSpace(options.DefaultRelease)
	}

	provider := &Telemetry{
		errorLogger:     options.ErrorLogger,
		metricsInterval: interval,
	}

	client, err := observe.New(observe.Config{
		Endpoint:       cfg.Endpoint,
		ProjectID:      cfg.ProjectID,
		ProjectKey:     cfg.ProjectKey,
		Service:        service,
		ServerID:       serverID,
		Environment:    strings.TrimSpace(cfg.Environment),
		Release:        release,
		HTTPClient:     options.HTTPClient,
		QueueSize:      cfg.QueueSize,
		BatchSize:      cfg.BatchSize,
		FlushInterval:  cfg.FlushInterval,
		RequestTimeout: cfg.RequestTimeout,
		MaxAttempts:    cfg.MaxAttempts,
		OnError:        provider.handleAsyncError,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize observe client: %w", err)
	}
	provider.client = client
	return provider, nil
}

// Enabled reports whether Observe export is active.
func (t *Telemetry) Enabled() bool {
	return t != nil && t.client != nil
}

// Client returns the underlying Observe SDK client, or nil when disabled.
func (t *Telemetry) Client() *observe.Client {
	if t == nil {
		return nil
	}
	return t.client
}

// MetricsInterval returns the configured periodic gauge reporting interval.
func (t *Telemetry) MetricsInterval() time.Duration {
	if t == nil || t.metricsInterval <= 0 {
		return defaultMetricsInterval
	}
	return t.metricsInterval
}

// Stats returns the Observe client delivery counters, or zero when disabled.
func (t *Telemetry) Stats() observe.Stats {
	if !t.Enabled() {
		return observe.Stats{}
	}
	return t.client.Stats()
}

// DroppedRecords returns the count of producer-side calls rejected locally
// (for example because the bounded queue was full).
func (t *Telemetry) DroppedRecords() uint64 {
	if t == nil {
		return 0
	}
	return t.droppedRecords.Load()
}

// RecordCounter emits an integral counter metric sample.
func (t *Telemetry) RecordCounter(ctx context.Context, name string, value int64, attributes observe.Attributes) {
	if !t.Enabled() {
		return
	}
	err := t.client.RecordMetric(ctx, observe.Metric{
		Name:       name,
		Type:       observe.MetricCounter,
		Value:      float64(value),
		Attributes: attributes,
	})
	t.noteProducerError(err)
}

// RecordGauge emits a point-in-time gauge metric sample.
func (t *Telemetry) RecordGauge(ctx context.Context, name string, value float64, unit string, attributes observe.Attributes) {
	if !t.Enabled() {
		return
	}
	err := t.client.RecordMetric(ctx, observe.Metric{
		Name:       name,
		Type:       observe.MetricGauge,
		Value:      value,
		Unit:       unit,
		Attributes: attributes,
	})
	t.noteProducerError(err)
}

// RecordDistribution emits a sampled distribution metric (such as latency or byte size).
func (t *Telemetry) RecordDistribution(ctx context.Context, name string, value float64, unit string, attributes observe.Attributes) {
	if !t.Enabled() {
		return
	}
	err := t.client.RecordMetric(ctx, observe.Metric{
		Name:       name,
		Type:       observe.MetricDistribution,
		Value:      value,
		Unit:       unit,
		Attributes: attributes,
	})
	t.noteProducerError(err)
}

// CaptureError captures a sanitized exception event into Observe.
func (t *Telemetry) CaptureError(ctx context.Context, cause error, tags map[string]string, userID string) {
	if !t.Enabled() || cause == nil {
		return
	}
	sanitizedCause := sanitizeError(cause)
	_, err := t.client.CaptureError(ctx, sanitizedCause, observe.EventOptions{
		Level:  observe.LogError,
		Tags:   tags,
		UserID: userID,
	})
	t.noteProducerError(err)
}

// StartSpan starts a root or child span when telemetry is enabled.
func (t *Telemetry) StartSpan(ctx context.Context, name, operation string, attributes observe.Attributes) (context.Context, SpanHandle) {
	if !t.Enabled() {
		return ctx, SpanHandle{}
	}
	spanCtx, span, err := t.client.StartSpan(ctx, observe.SpanOptions{
		Name:       name,
		Operation:  operation,
		Attributes: attributes,
	})
	if err != nil {
		t.noteProducerError(err)
		return ctx, SpanHandle{}
	}
	return spanCtx, SpanHandle{span: span}
}

// ExtractHTTP extracts an inbound W3C traceparent header when valid, failing closed
// by returning ctx unchanged if the header is missing or malformed.
func (t *Telemetry) ExtractHTTP(ctx context.Context, header http.Header) context.Context {
	if !t.Enabled() {
		return ctx
	}
	extracted, err := observe.ExtractHTTP(ctx, header)
	if err != nil {
		return ctx
	}
	return extracted
}

// InjectHTTP writes the active span's W3C traceparent header onto outbound requests.
func (t *Telemetry) InjectHTTP(ctx context.Context, header http.Header) {
	if !t.Enabled() || header == nil {
		return
	}
	_ = observe.InjectHTTP(ctx, header)
}

// WrapHTTPTransport returns an http.RoundTripper that propagates active Observe
// traces onto outbound HTTP requests via W3C traceparent.
func (t *Telemetry) WrapHTTPTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if !t.Enabled() {
		return base
	}
	return &traceInjectTransport{
		base:      base,
		telemetry: t,
	}
}

type traceInjectTransport struct {
	base      http.RoundTripper
	telemetry *Telemetry
}

func (rt *traceInjectTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	cloned := request.Clone(request.Context())
	rt.telemetry.InjectHTTP(cloned.Context(), cloned.Header)
	return rt.base.RoundTrip(cloned)
}

// Flush waits for all telemetry accepted before this call to be delivered.
func (t *Telemetry) Flush(ctx context.Context) error {
	if !t.Enabled() {
		return nil
	}
	return t.client.Flush(ctx)
}

// Shutdown stops accepting new telemetry and flushes queued records to Observe.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if !t.Enabled() {
		return nil
	}
	return t.client.Shutdown(ctx)
}

// SpanStatusForHTTP maps an HTTP response status code and request context error
// to an Observe SpanStatus.
func SpanStatusForHTTP(statusCode int, ctxErr error) observe.SpanStatus {
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return observe.SpanStatusDeadlineExceeded
	}
	if errors.Is(ctxErr, context.Canceled) {
		return observe.SpanStatusCanceled
	}
	switch {
	case statusCode >= http.StatusInternalServerError:
		return observe.SpanStatusInternalError
	case statusCode == http.StatusBadRequest:
		return observe.SpanStatusInvalidArgument
	default:
		return observe.SpanStatusOK
	}
}

func (t *Telemetry) handleAsyncError(err error) {
	if t.errorLogger != nil && err != nil {
		t.errorLogger.Warn("observe telemetry delivery failed", slog.String("error", SanitizeText(err.Error())))
	}
}

func (t *Telemetry) noteProducerError(err error) {
	if err == nil {
		return
	}
	t.droppedRecords.Add(1)
	if errors.Is(err, observe.ErrQueueFull) || errors.Is(err, observe.ErrClosed) {
		return
	}
	if t.errorLogger != nil {
		t.errorLogger.Debug("observe telemetry record rejected", slog.String("error", SanitizeText(err.Error())))
	}
}

type sanitizedError struct {
	message string
}

func (e *sanitizedError) Error() string {
	return e.message
}

func sanitizeError(cause error) error {
	if cause == nil {
		return nil
	}
	original := cause.Error()
	redacted := SanitizeText(original)
	if redacted == original {
		return cause
	}
	return &sanitizedError{message: redacted}
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"
	"github.com/cafecito-games/observe/sdk/go/observetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
)

func TestNoopTelemetryIsSafe(t *testing.T) {
	t.Parallel()

	tel, err := telemetry.New(config.ObserveConfig{Enabled: false}, telemetry.Options{})
	require.NoError(t, err)
	assert.False(t, tel.Enabled())
	assert.NotNil(t, tel.Client())

	ctx := context.Background()
	ctx, span := tel.StartSpan(ctx, "root", "test", observe.Attributes{"k": "v"})
	assert.NoError(t, span.SetName("renamed"))
	assert.NoError(t, span.SetAttribute("extra", 1))
	assert.NoError(t, span.End(observe.SpanStatusOK))

	tel.RecordCounter(ctx, "boveda.test.count", 1, nil)
	tel.RecordGauge(ctx, "boveda.test.gauge", 2.5, observe.UnitSecond, nil)
	tel.RecordDistribution(ctx, "boveda.test.dist", 3.1, observe.UnitMillisecond, nil)
	tel.RecordDuration(ctx, "boveda.test.dur", 5*time.Millisecond, nil)
	tel.CaptureError(ctx, errors.New("boom"), map[string]string{"tag": "v"}, "u1")

	var localBuf bytes.Buffer
	logger := tel.NewLogger(slog.NewJSONHandler(&localBuf, &slog.HandlerOptions{Level: slog.LevelInfo}), telemetry.LoggerOptions{})
	logger.InfoContext(ctx, "hello local", slog.String("secret_value", "top-secret"))

	assert.Contains(t, localBuf.String(), "hello local")
	assert.NotContains(t, localBuf.String(), "top-secret")
	assert.Contains(t, localBuf.String(), "[REDACTED]")

	require.NoError(t, tel.Flush(ctx))
	require.NoError(t, tel.Shutdown(ctx))
}

func TestTelemetryIngestLogsMetricsSpansAndRedaction(t *testing.T) {
	t.Parallel()

	recorder := observetest.NewServer(t)
	tel, err := telemetry.New(config.ObserveConfig{
		Enabled:       true,
		Endpoint:      recorder.URL(),
		ProjectID:     "boveda-test",
		ProjectKey:    "obs_key_supersecret",
		Service:       "boveda",
		ServerID:      "node-1",
		Environment:   "test",
		Release:       "boveda@1.0.0",
		FlushInterval: 20 * time.Millisecond,
	}, telemetry.Options{})
	require.NoError(t, err)
	require.True(t, tel.Enabled())

	var localBuf bytes.Buffer
	logger := tel.NewLogger(
		slog.NewJSONHandler(&localBuf, &slog.HandlerOptions{Level: slog.LevelInfo}),
		telemetry.LoggerOptions{
			ObserveLevel: slog.LevelDebug,
			AddSource:    true,
			Attributes:   observe.Attributes{"component": "server"},
		},
	)

	ctx, rootSpan := tel.StartSpan(context.Background(), "GET", "http.server", observe.Attributes{"listener": "workload"})
	require.NoError(t, rootSpan.SetName("GET /v1/healthz"))
	childCtx, childSpan := tel.StartSpan(ctx, "vault.ping", "vault", nil)

	logger.InfoContext(childCtx, "request with Bearer tok_abc123 and bvd_tok_xyz987",
		slog.String("secret_value", "do-not-leak"),
		slog.String("client_secret", "bvd_sec_secret123"),
		slog.String("safe_field", "visible-value"),
		slog.Group("auth", slog.String("authorization", "Bearer hidden"), slog.String("method", "universal")),
	)

	tel.RecordCounter(childCtx, "boveda.http.requests", 1, observe.Attributes{"listener": "workload", "method": "GET"})
	tel.RecordDuration(childCtx, "boveda.http.request.duration_ms", 4200*time.Microsecond, observe.Attributes{"listener": "workload"})
	tel.CaptureError(childCtx, errors.New("failed with bvd_tok_leakme and bvd_sec_alsosecret"), map[string]string{"component": "server"}, "actor-1")

	require.NoError(t, childSpan.End(observe.SpanStatusOK))
	require.NoError(t, rootSpan.End(observe.SpanStatusOK))

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, tel.Shutdown(shutdownCtx))

	stats := tel.Stats()
	assert.GreaterOrEqual(t, stats.Sent, uint64(4))
	assert.Zero(t, stats.Failed)

	localOutput := localBuf.String()
	assert.Contains(t, localOutput, "visible-value")
	for _, sensitive := range []string{"do-not-leak", "tok_abc123", "bvd_tok_xyz987", "bvd_sec_secret123"} {
		assert.NotContains(t, localOutput, sensitive)
	}

	// Verify structured transactions & child spans
	transactions := recorder.Transactions()
	require.Len(t, transactions, 1)
	assert.Equal(t, "GET /v1/healthz", transactions[0].Name)
	assert.Equal(t, "http.server", transactions[0].Operation)
	require.Len(t, transactions[0].Spans, 1)
	assert.Equal(t, "vault.ping", transactions[0].Spans[0].Name)
	traceID := transactions[0].TraceID
	assert.NotEmpty(t, traceID)

	// Verify structured logs & redaction & trace correlation
	logs := recorder.Logs()
	require.Len(t, logs, 1)
	assert.Equal(t, traceID, logs[0].TraceID)
	assert.Equal(t, "visible-value", logs[0].Attributes["safe_field"])
	assert.Equal(t, "[REDACTED]", logs[0].Attributes["secret_value"])
	assert.Equal(t, "[REDACTED]", logs[0].Attributes["client_secret"])
	assert.Equal(t, "[REDACTED]", logs[0].Attributes["auth.authorization"])
	assert.Equal(t, "universal", logs[0].Attributes["auth.method"])
	assert.NotContains(t, logs[0].Message, "tok_abc123")
	assert.NotContains(t, logs[0].Message, "bvd_tok_xyz987")

	// Verify typed metrics
	metrics := recorder.Metrics()
	metricByName := make(map[string]observetest.RecordedMetric, len(metrics))
	for _, metric := range metrics {
		metricByName[metric.Name] = metric
	}
	assert.Contains(t, metricByName, "boveda.http.requests")
	assert.Equal(t, observe.MetricCounter, metricByName["boveda.http.requests"].Type)
	assert.Equal(t, traceID, metricByName["boveda.http.requests"].TraceID)
	assert.Contains(t, metricByName, "boveda.http.request.duration_ms")
	assert.Equal(t, observe.MetricDistribution, metricByName["boveda.http.request.duration_ms"].Type)
	assert.Equal(t, observe.UnitMillisecond, metricByName["boveda.http.request.duration_ms"].Unit)

	// Verify captured error & redaction
	capturedErrors := recorder.Errors()
	require.Len(t, capturedErrors, 1)
	assert.Equal(t, traceID, capturedErrors[0].TraceID)
	assert.Equal(t, "actor-1", capturedErrors[0].UserID)
	assert.NotContains(t, capturedErrors[0].Value, "bvd_tok_leakme")
	assert.NotContains(t, capturedErrors[0].Value, "bvd_sec_alsosecret")
	assert.Contains(t, capturedErrors[0].Value, "[REDACTED]")
}

type failingPingStore struct {
	storage.Store
	pingErr error
}

func (f *failingPingStore) Ping(context.Context) error {
	return f.pingErr
}

func TestWrapStoreInstrumentsAndCapturesErrors(t *testing.T) {
	t.Parallel()

	recorder := observetest.NewServer(t)
	tel, err := telemetry.New(config.ObserveConfig{
		Enabled:       true,
		Endpoint:      recorder.URL(),
		ProjectID:     "1",
		ProjectKey:    "k1",
		FlushInterval: 20 * time.Millisecond,
	}, telemetry.Options{})
	require.NoError(t, err)

	var localBuf bytes.Buffer
	logger := tel.NewLogger(slog.NewJSONHandler(&localBuf, &slog.HandlerOptions{Level: slog.LevelInfo}), telemetry.LoggerOptions{})

	base := &failingPingStore{
		Store:   storage.NewMemoryStore("prefix"),
		pingErr: errors.New("backend unreachable"),
	}
	wrapped := telemetry.WrapStore(base, tel, logger)

	ctx, root := tel.StartSpan(context.Background(), "storage.test", "test", nil)
	require.NoError(t, wrapped.Put(ctx, "vault/projects/uzir/envs/prod/secrets/abcd1234.enc", []byte("ciphertext"), "application/json"))
	got, err := wrapped.Get(ctx, "vault/projects/uzir/envs/prod/secrets/abcd1234.enc")
	require.NoError(t, err)
	assert.Equal(t, []byte("ciphertext"), got)

	_, err = wrapped.Get(ctx, "vault/projects/uzir/envs/prod/secrets/missing.enc")
	require.ErrorIs(t, err, storage.ErrObjectNotFound)

	listed, err := wrapped.List(ctx, "vault/")
	require.NoError(t, err)
	assert.Len(t, listed, 1)

	require.NoError(t, wrapped.Delete(ctx, "vault/projects/uzir/envs/prod/secrets/abcd1234.enc"))
	require.ErrorContains(t, wrapped.Ping(ctx), "backend unreachable")
	require.NoError(t, root.End(observe.SpanStatusOK))

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, tel.Shutdown(shutdownCtx))

	metricNames := make(map[string]bool)
	for _, metric := range recorder.Metrics() {
		metricNames[metric.Name] = true
	}
	assert.True(t, metricNames["boveda.storage.operations"])
	assert.True(t, metricNames["boveda.storage.operation.duration_ms"])
	assert.True(t, metricNames["boveda.storage.bytes"])

	capturedErrors := recorder.Errors()
	require.Len(t, capturedErrors, 1)
	assert.Contains(t, capturedErrors[0].Value, "backend unreachable")

	encodedMetrics, err := json.Marshal(recorder.Metrics())
	require.NoError(t, err)
	assert.NotContains(t, string(encodedMetrics), "abcd1234.enc", "secret object key hashes must not leak into telemetry")

	assert.Contains(t, localBuf.String(), "storage operation failed")
	assert.NotContains(t, localBuf.String(), "missing.enc", "ErrObjectNotFound should not be logged as an error")
}

func TestWrapHTTPTransportInjectsTraceparent(t *testing.T) {
	t.Parallel()

	recorder := observetest.NewServer(t)
	tel, err := telemetry.New(config.ObserveConfig{
		Enabled:    true,
		Endpoint:   recorder.URL(),
		ProjectID:  "1",
		ProjectKey: "k1",
	}, telemetry.Options{})
	require.NoError(t, err)
	defer func() { _ = tel.Shutdown(context.Background()) }()

	var receivedTraceparent string
	downstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		receivedTraceparent = request.Header.Get("traceparent")
		writer.WriteHeader(http.StatusOK)
	}))
	defer downstream.Close()

	httpClient := &http.Client{
		Transport: tel.WrapHTTPTransport(downstream.Client().Transport),
	}

	ctx, span := tel.StartSpan(context.Background(), "broker.login", "agent.auth", nil)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, downstream.URL, nil)
	require.NoError(t, err)

	response, err := httpClient.Do(request)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.NoError(t, span.End(observe.SpanStatusOK))

	assert.Equal(t, "00-"+span.TraceID()+"-"+span.SpanID()+"-01", receivedTraceparent)
}

func TestStartMetricsLoopEmitsRuntimeAndCustomGauges(t *testing.T) {
	t.Parallel()

	recorder := observetest.NewServer(t)
	tel, err := telemetry.New(config.ObserveConfig{
		Enabled:         true,
		Endpoint:        recorder.URL(),
		ProjectID:       "1",
		ProjectKey:      "k1",
		MetricsInterval: 20 * time.Millisecond,
		FlushInterval:   20 * time.Millisecond,
	}, telemetry.Options{})
	require.NoError(t, err)

	loopCtx, cancelLoop := context.WithCancel(context.Background())
	var calls atomic.Int32
	wait := tel.StartMetricsLoop(loopCtx, func(ctx context.Context, provider *telemetry.Telemetry) {
		calls.Add(1)
		provider.RecordGauge(ctx, "boveda.vault.secrets", 42, "", nil)
	})

	require.Eventually(t, func() bool { return calls.Load() >= 2 }, 2*time.Second, 10*time.Millisecond)
	cancelLoop()
	wait()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, tel.Shutdown(shutdownCtx))

	metricNames := make(map[string]bool)
	for _, metric := range recorder.Metrics() {
		metricNames[metric.Name] = true
	}
	assert.True(t, metricNames["boveda.runtime.goroutines"])
	assert.True(t, metricNames["boveda.runtime.memory.alloc_bytes"])
	assert.True(t, metricNames["boveda.vault.secrets"])
}

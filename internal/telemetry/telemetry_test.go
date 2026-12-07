// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package telemetry_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/internal/storage"
	"github.com/cafecito-games/boveda/internal/telemetry"
)

type capturedEnvelope struct {
	Path    string
	AuthHdr string
	Body    string
}

type fakeObserveServer struct {
	server    *httptest.Server
	mu        sync.Mutex
	envelopes []capturedEnvelope
}

func newFakeObserveServer(t *testing.T) *fakeObserveServer {
	t.Helper()
	fake := &fakeObserveServer{}
	fake.server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		fake.mu.Lock()
		fake.envelopes = append(fake.envelopes, capturedEnvelope{
			Path:    request.URL.Path,
			AuthHdr: request.Header.Get("X-Sentry-Auth"),
			Body:    string(body),
		})
		fake.mu.Unlock()
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte(`{"id":"ok"}`))
	}))
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *fakeObserveServer) allBodies() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var builder strings.Builder
	for _, envelope := range f.envelopes {
		builder.WriteString(envelope.Body)
		builder.WriteByte('\n')
	}
	return builder.String()
}

func TestNoopTelemetryIsSafe(t *testing.T) {
	t.Parallel()

	tel, err := telemetry.New(config.ObserveConfig{Enabled: false}, telemetry.Options{})
	require.NoError(t, err)
	assert.False(t, tel.Enabled())
	assert.Nil(t, tel.Client())

	ctx := context.Background()
	ctx, span := tel.StartSpan(ctx, "root", "test", observe.Attributes{"k": "v"})
	span.SetAttribute("extra", 1)
	span.End(observe.SpanStatusOK)

	tel.RecordCounter(ctx, "boveda.test.count", 1, nil)
	tel.RecordGauge(ctx, "boveda.test.gauge", 2.5, "second", nil)
	tel.RecordDistribution(ctx, "boveda.test.dist", 3.1, "millisecond", nil)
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

	fake := newFakeObserveServer(t)
	tel, err := telemetry.New(config.ObserveConfig{
		Enabled:       true,
		Endpoint:      fake.server.URL,
		ProjectID:     "boveda-test",
		ProjectKey:    "obs_key_supersecret",
		Service:       "boveda",
		ServerID:      "node-1",
		Environment:   "test",
		Release:       "boveda@1.0.0",
		FlushInterval: 20 * time.Millisecond,
	}, telemetry.Options{
		HTTPClient: fake.server.Client(),
	})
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

	ctx, rootSpan := tel.StartSpan(context.Background(), "GET /v1/healthz", "http.server", observe.Attributes{"listener": "workload"})
	childCtx, childSpan := tel.StartSpan(ctx, "vault.ping", "vault", nil)

	logger.InfoContext(childCtx, "request with Bearer tok_abc123 and bvd_tok_xyz987",
		slog.String("secret_value", "do-not-leak"),
		slog.String("client_secret", "bvd_sec_secret123"),
		slog.String("safe_field", "visible-value"),
		slog.Group("auth", slog.String("authorization", "Bearer hidden"), slog.String("method", "universal")),
	)

	tel.RecordCounter(childCtx, "boveda.http.requests", 1, observe.Attributes{"listener": "workload", "method": "GET"})
	tel.RecordDistribution(childCtx, "boveda.http.request.duration_ms", 4.2, "millisecond", observe.Attributes{"listener": "workload"})
	tel.CaptureError(childCtx, errors.New("failed with bvd_tok_leakme and bvd_sec_alsosecret"), map[string]string{"component": "server"}, "actor-1")

	childSpan.End(observe.SpanStatusOK)
	rootSpan.End(observe.SpanStatusOK)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, tel.Shutdown(shutdownCtx))

	stats := tel.Stats()
	assert.GreaterOrEqual(t, stats.Sent, uint64(4))
	assert.Zero(t, stats.Failed)

	localOutput := localBuf.String()
	assert.Contains(t, localOutput, "visible-value")
	assert.NotContains(t, localOutput, "do-not-leak")
	assert.NotContains(t, localOutput, "tok_abc123")
	assert.NotContains(t, localOutput, "bvd_tok_xyz987")
	assert.NotContains(t, localOutput, "bvd_sec_secret123")

	wireOutput := fake.allBodies()
	assert.Contains(t, wireOutput, "boveda.http.requests")
	assert.Contains(t, wireOutput, "boveda.http.request.duration_ms")
	assert.Contains(t, wireOutput, "visible-value")
	assert.Contains(t, wireOutput, "GET /v1/healthz")
	assert.Contains(t, wireOutput, "vault.ping")
	assert.NotContains(t, wireOutput, "do-not-leak")
	assert.NotContains(t, wireOutput, "tok_abc123")
	assert.NotContains(t, wireOutput, "bvd_tok_xyz987")
	assert.NotContains(t, wireOutput, "bvd_sec_secret123")
	assert.NotContains(t, wireOutput, "bvd_tok_leakme")
	assert.NotContains(t, wireOutput, "bvd_sec_alsosecret")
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

	fake := newFakeObserveServer(t)
	tel, err := telemetry.New(config.ObserveConfig{
		Enabled:       true,
		Endpoint:      fake.server.URL,
		ProjectID:     "1",
		ProjectKey:    "k1",
		FlushInterval: 20 * time.Millisecond,
	}, telemetry.Options{
		HTTPClient: fake.server.Client(),
	})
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
	root.End(observe.SpanStatusOK)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, tel.Shutdown(shutdownCtx))

	wireOutput := fake.allBodies()
	assert.Contains(t, wireOutput, "boveda.storage.operations")
	assert.Contains(t, wireOutput, "boveda.storage.operation.duration_ms")
	assert.Contains(t, wireOutput, "boveda.storage.bytes")
	assert.Contains(t, wireOutput, "backend unreachable")
	assert.NotContains(t, wireOutput, "abcd1234.enc", "secret object key hashes must not leak into telemetry")
	assert.Contains(t, localBuf.String(), "storage operation failed")
	assert.NotContains(t, localBuf.String(), "missing.enc", "ErrObjectNotFound should not be logged as an error")
}

func TestWrapHTTPTransportInjectsTraceparent(t *testing.T) {
	t.Parallel()

	fake := newFakeObserveServer(t)
	tel, err := telemetry.New(config.ObserveConfig{
		Enabled:    true,
		Endpoint:   fake.server.URL,
		ProjectID:  "1",
		ProjectKey: "k1",
	}, telemetry.Options{HTTPClient: fake.server.Client()})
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
	span.End(observe.SpanStatusOK)

	assert.Regexp(t, `^00-[0-9a-f]{32}-[0-9a-f]{16}-01$`, receivedTraceparent)
}

func TestStartMetricsLoopEmitsRuntimeAndCustomGauges(t *testing.T) {
	t.Parallel()

	fake := newFakeObserveServer(t)
	tel, err := telemetry.New(config.ObserveConfig{
		Enabled:         true,
		Endpoint:        fake.server.URL,
		ProjectID:       "1",
		ProjectKey:      "k1",
		MetricsInterval: 20 * time.Millisecond,
		FlushInterval:   20 * time.Millisecond,
	}, telemetry.Options{HTTPClient: fake.server.Client()})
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

	wireOutput := fake.allBodies()
	assert.Contains(t, wireOutput, "boveda.runtime.goroutines")
	assert.Contains(t, wireOutput, "boveda.runtime.memory.alloc_bytes")
	assert.Contains(t, wireOutput, "boveda.vault.secrets")
}

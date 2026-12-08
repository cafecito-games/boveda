// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package broker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cafecito-games/observe/sdk/go/observetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/broker"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
)

func TestBrokerRunOnceAtomicWriteAndPermissions(t *testing.T) {
	sinkDir := t.TempDir()
	sinkPath := filepath.Join(sinkDir, "nested", "agent-token")

	var logBuffer bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuffer, nil))

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/auth/universal/login" {
			http.NotFound(writer, request)
			return
		}
		var loginReq client.LoginUniversalRequest
		if !assert.NoError(t, json.NewDecoder(request.Body).Decode(&loginReq), "decode login request") {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if loginReq.ClientID != "agent-id" || loginReq.ClientSecret != "super-secret-value" {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(client.TokenResponse{
			AccessToken:  "bvd_tok_super_sensitive_token",
			TokenType:    "Bearer",
			ExpiresAt:    time.Now().Add(15 * time.Minute).UTC(),
			MaxExpiresAt: time.Now().Add(2 * time.Hour).UTC(),
			IdentityID:   "agent-id",
			IdentityName: "prod-agent",
		})
	}))
	defer server.Close()

	agentBroker, err := broker.New(config.AgentConfig{
		URL:          server.URL,
		ClientID:     "agent-id",
		ClientSecret: "super-secret-value",
		SinkPath:     sinkPath,
		SinkMode:     0o640,
	}, logger, broker.WithHTTPClient(server.Client()))
	require.NoError(t, err, "broker.New")

	token, err := agentBroker.RunOnce(context.Background())
	require.NoError(t, err, "RunOnce")
	assert.Equal(t, "bvd_tok_super_sensitive_token", token.AccessToken)

	data, err := os.ReadFile(sinkPath)
	require.NoError(t, err, "read sink file")
	assert.Equal(t, "bvd_tok_super_sensitive_token", string(data))

	info, err := os.Stat(sinkPath)
	require.NoError(t, err, "stat sink file")
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())

	entries, err := os.ReadDir(filepath.Dir(sinkPath))
	require.NoError(t, err, "readdir sink parent")
	require.Len(t, entries, 1)
	assert.Equal(t, "agent-token", entries[0].Name())

	logs := logBuffer.String()
	assert.NotContains(t, logs, "bvd_tok_super_sensitive_token", "broker logs must never contain raw tokens")
	assert.NotContains(t, logs, "super-secret-value", "broker logs must never contain client secrets")
}

func TestBrokerRenewLoopAndReloginAfterMaxExpiresAt(t *testing.T) {
	sinkPath := filepath.Join(t.TempDir(), "token")

	var clockMu sync.Mutex
	currentTime := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	now := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return currentTime
	}
	advanceClock := func(delta time.Duration) {
		clockMu.Lock()
		currentTime = currentTime.Add(delta)
		clockMu.Unlock()
	}

	var loginCount atomic.Int32
	var renewCount atomic.Int32
	reloggedIn := make(chan struct{}, 1)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/auth/universal/login":
			count := loginCount.Add(1)
			issuedAt := now()
			resp := client.TokenResponse{
				AccessToken:  fmt.Sprintf("login-token-%d", count),
				TokenType:    "Bearer",
				ExpiresAt:    issuedAt.Add(30 * time.Millisecond),
				MaxExpiresAt: issuedAt.Add(60 * time.Millisecond),
				IdentityID:   "agent-1",
				IdentityName: "agent",
			}
			_ = json.NewEncoder(writer).Encode(resp)
			if count >= 2 {
				select {
				case reloggedIn <- struct{}{}:
				default:
				}
			}
		case "/v1/auth/token/renew":
			count := renewCount.Add(1)
			// Advance clock so renewal clamps to MaxExpiresAt, triggering fresh login on next cycle.
			advanceClock(25 * time.Millisecond)
			tNow := now()
			resp := client.TokenResponse{
				AccessToken:  fmt.Sprintf("renew-token-%d", count),
				TokenType:    "Bearer",
				ExpiresAt:    tNow.Add(35 * time.Millisecond),
				MaxExpiresAt: tNow.Add(35 * time.Millisecond),
				IdentityID:   "agent-1",
				IdentityName: "agent",
			}
			_ = json.NewEncoder(writer).Encode(resp)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	agentBroker, err := broker.New(config.AgentConfig{
		URL:           server.URL,
		ClientID:      "agent-1",
		ClientSecret:  "secret-1",
		SinkPath:      sinkPath,
		SinkMode:      0o640,
		RenewRatio:    0.5,
		RetryInterval: 10 * time.Millisecond,
	}, slog.New(slog.DiscardHandler),
		broker.WithHTTPClient(server.Client()),
		broker.WithClock(now),
		broker.WithMinRefreshInterval(10*time.Millisecond),
	)
	require.NoError(t, err, "broker.New")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		runDone <- agentBroker.Run(ctx)
	}()

	select {
	case <-reloggedIn:
	case <-time.After(3 * time.Second):
		require.FailNowf(t, "timed out waiting for renewal and MaxExpiresAt relogin", "logins=%d renews=%d", loginCount.Load(), renewCount.Load())
	}

	deadline := time.Now().Add(time.Second)
	var finalToken []byte
	for time.Now().Before(deadline) {
		finalToken, err = os.ReadFile(sinkPath)
		if err == nil && strings.HasPrefix(string(finalToken), "login-token-") && string(finalToken) != "login-token-1" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	require.NoError(t, <-runDone, "Run returned unexpected error on graceful shutdown")

	assert.GreaterOrEqual(t, renewCount.Load(), int32(1), "expected at least 1 renew call before relogin")
	assert.GreaterOrEqual(t, loginCount.Load(), int32(2), "expected at least 2 login calls after MaxExpiresAt reached")

	require.NoError(t, err, "read final sink")
	assert.True(t, strings.HasPrefix(string(finalToken), "login-token-"), "final sink token = %q, expected fresh login-token-* after relogin", string(finalToken))
	assert.NotEqual(t, "login-token-1", string(finalToken), "expected fresh token after relogin")
}

func TestBrokerRetryAfterTransientFailureAndRenewFallback(t *testing.T) {
	sinkPath := filepath.Join(t.TempDir(), "token")

	var loginAttempts atomic.Int32
	var renewAttempts atomic.Int32
	fallbackCompleted := make(chan struct{}, 1)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/auth/universal/login":
			attempt := loginAttempts.Add(1)
			if attempt <= 2 {
				writer.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(writer).Encode(map[string]string{"error": "starting up", "code": "unavailable"})
				return
			}
			now := time.Now().UTC()
			_ = json.NewEncoder(writer).Encode(client.TokenResponse{
				AccessToken:  fmt.Sprintf("tok-%d", attempt),
				TokenType:    "Bearer",
				ExpiresAt:    now.Add(40 * time.Millisecond),
				MaxExpiresAt: now.Add(time.Hour),
				IdentityID:   "agent-1",
			})
			if attempt >= 4 {
				select {
				case fallbackCompleted <- struct{}{}:
				default:
				}
			}
		case "/v1/auth/token/renew":
			renewAttempts.Add(1)
			// Simulate revoked/rejected renewal to verify immediate fallback to LoginUniversal.
			writer.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(writer).Encode(map[string]string{"error": "token revoked", "code": "unauthorized"})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	agentBroker, err := broker.New(config.AgentConfig{
		URL:           server.URL,
		ClientID:      "agent-1",
		ClientSecret:  "secret-1",
		SinkPath:      sinkPath,
		SinkMode:      0o640,
		RenewRatio:    0.5,
		RetryInterval: 10 * time.Millisecond,
	}, slog.New(slog.DiscardHandler),
		broker.WithHTTPClient(server.Client()),
		broker.WithMinRefreshInterval(10*time.Millisecond),
		broker.WithRemoveSinkOnExit(true),
	)
	require.NoError(t, err, "broker.New")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		runDone <- agentBroker.Run(ctx)
	}()

	select {
	case <-fallbackCompleted:
	case <-time.After(3 * time.Second):
		require.FailNowf(t, "timed out waiting for retry + renew fallback", "logins=%d renews=%d", loginAttempts.Load(), renewAttempts.Load())
	}

	// Wait briefly for the post-fallback token to be written atomically to the sink.
	deadline := time.Now().Add(time.Second)
	var sinkData []byte
	for time.Now().Before(deadline) {
		sinkData, err = os.ReadFile(sinkPath)
		if err == nil && string(sinkData) == "tok-4" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	require.NoError(t, err, "read sink before shutdown")
	assert.True(t, strings.HasPrefix(string(sinkData), "tok-"), "expected post-fallback token in sink, got %q", string(sinkData))
	assert.NotEqual(t, "tok-3", string(sinkData), "expected post-fallback token in sink")

	cancel()
	require.NoError(t, <-runDone, "Run error")

	assert.GreaterOrEqual(t, renewAttempts.Load(), int32(1), "expected at least 1 renew attempt before fallback")

	// WithRemoveSinkOnExit(true) should remove the sink file on clean shutdown.
	_, err = os.Stat(sinkPath)
	assert.ErrorIs(t, err, os.ErrNotExist, "expected sink file to be removed on exit")
}

func TestBrokerObserveTelemetryAndTracePropagation(t *testing.T) {
	t.Parallel()

	recorder := observetest.NewServer(t)

	var (
		mu          sync.Mutex
		traceparent string
	)
	bovedaServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mu.Lock()
		traceparent = request.Header.Get("traceparent")
		mu.Unlock()
		writer.Header().Set("Content-Type", "application/json")
		now := time.Now().UTC()
		_ = json.NewEncoder(writer).Encode(client.TokenResponse{
			AccessToken:  "bvd_tok_super_secret_broker_token",
			TokenType:    "Bearer",
			ExpiresAt:    now.Add(15 * time.Minute),
			MaxExpiresAt: now.Add(2 * time.Hour),
			IdentityID:   "agent-obs",
			IdentityName: "Agent Observe",
		})
	}))
	defer bovedaServer.Close()

	tel, err := telemetry.New(config.ObserveConfig{
		Enabled:       true,
		Endpoint:      recorder.URL(),
		ProjectID:     "boveda-agent",
		ProjectKey:    "obs_agent_key",
		FlushInterval: 20 * time.Millisecond,
	}, telemetry.Options{})
	require.NoError(t, err)

	var localBuf bytes.Buffer
	logger := tel.NewLogger(
		slog.NewJSONHandler(&localBuf, &slog.HandlerOptions{Level: slog.LevelInfo}),
		telemetry.LoggerOptions{ObserveLevel: slog.LevelInfo},
	)

	sinkPath := filepath.Join(t.TempDir(), "token")
	agentBroker, err := broker.New(config.AgentConfig{
		URL:          bovedaServer.URL,
		ClientID:     "agent-obs",
		ClientSecret: "bvd_sec_super_secret_agent_cred",
		SinkPath:     sinkPath,
	}, logger, broker.WithHTTPClient(bovedaServer.Client()), broker.WithTelemetry(tel))
	require.NoError(t, err)

	_, err = agentBroker.RunOnce(context.Background())
	require.NoError(t, err)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, tel.Shutdown(shutdownCtx))

	mu.Lock()
	gotTraceparent := traceparent
	mu.Unlock()

	transactions := recorder.Transactions()
	require.Len(t, transactions, 1)
	assert.Equal(t, "broker.login", transactions[0].Name)
	assert.Equal(t, "00-"+transactions[0].TraceID+"-"+transactions[0].SpanID+"-01", gotTraceparent)

	metricNames := make(map[string]bool)
	for _, metric := range recorder.Metrics() {
		metricNames[metric.Name] = true
	}
	assert.True(t, metricNames["boveda.agent.auth.operations"])
	assert.True(t, metricNames["boveda.agent.auth.duration_ms"])
	assert.True(t, metricNames["boveda.agent.sink.writes"])
	assert.True(t, metricNames["boveda.agent.token.ttl_seconds"])

	logs := recorder.Logs()
	require.Len(t, logs, 1)
	assert.Equal(t, "broker updated token via universal auth", logs[0].Message)
	assert.Equal(t, transactions[0].TraceID, logs[0].TraceID)

	telemetryDump, err := json.Marshal(struct {
		Metrics      []observetest.RecordedMetric
		Logs         []observetest.RecordedLog
		Transactions []observetest.RecordedTransaction
	}{
		Metrics:      recorder.Metrics(),
		Logs:         logs,
		Transactions: transactions,
	})
	require.NoError(t, err)
	assert.NotContains(t, string(telemetryDump), "bvd_tok_super_secret_broker_token")
	assert.NotContains(t, string(telemetryDump), "bvd_sec_super_secret_agent_cred")
	assert.NotContains(t, localBuf.String(), "bvd_tok_super_secret_broker_token")
	assert.NotContains(t, localBuf.String(), "bvd_sec_super_secret_agent_cred")
}

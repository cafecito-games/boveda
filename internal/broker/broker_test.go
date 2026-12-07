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

	"github.com/cafecito-games/boveda/internal/broker"
	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/pkg/client"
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
		if err := json.NewDecoder(request.Body).Decode(&loginReq); err != nil {
			t.Fatalf("decode login request: %v", err)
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
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	token, err := agentBroker.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if token.AccessToken != "bvd_tok_super_sensitive_token" {
		t.Fatalf("unexpected token response: %+v", token)
	}

	data, err := os.ReadFile(sinkPath)
	if err != nil {
		t.Fatalf("read sink file: %v", err)
	}
	if string(data) != "bvd_tok_super_sensitive_token" {
		t.Fatalf("sink contents = %q, want %q", string(data), "bvd_tok_super_sensitive_token")
	}

	info, err := os.Stat(sinkPath)
	if err != nil {
		t.Fatalf("stat sink file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o640 {
		t.Fatalf("sink mode = %04o, want 0640", got)
	}

	entries, err := os.ReadDir(filepath.Dir(sinkPath))
	if err != nil {
		t.Fatalf("readdir sink parent: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "agent-token" {
		t.Fatalf("unexpected leftover files in sink directory: %v", entries)
	}

	logs := logBuffer.String()
	if strings.Contains(logs, "bvd_tok_super_sensitive_token") || strings.Contains(logs, "super-secret-value") {
		t.Fatalf("broker logs must never contain raw tokens or client secrets: %s", logs)
	}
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
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		runDone <- agentBroker.Run(ctx)
	}()

	select {
	case <-reloggedIn:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for renewal and MaxExpiresAt relogin (logins=%d renews=%d)", loginCount.Load(), renewCount.Load())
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
	if err := <-runDone; err != nil {
		t.Fatalf("Run returned unexpected error on graceful shutdown: %v", err)
	}

	if renewCount.Load() < 1 {
		t.Fatalf("expected at least 1 renew call before relogin, got %d", renewCount.Load())
	}
	if loginCount.Load() < 2 {
		t.Fatalf("expected at least 2 login calls after MaxExpiresAt reached, got %d", loginCount.Load())
	}

	if err != nil {
		t.Fatalf("read final sink: %v", err)
	}
	if !strings.HasPrefix(string(finalToken), "login-token-") || string(finalToken) == "login-token-1" {
		t.Fatalf("final sink token = %q, expected fresh login-token-* after relogin", string(finalToken))
	}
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
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		runDone <- agentBroker.Run(ctx)
	}()

	select {
	case <-fallbackCompleted:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for retry + renew fallback (logins=%d renews=%d)", loginAttempts.Load(), renewAttempts.Load())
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
	if err != nil {
		t.Fatalf("read sink before shutdown: %v", err)
	}
	if !strings.HasPrefix(string(sinkData), "tok-") || string(sinkData) == "tok-3" {
		t.Fatalf("expected post-fallback token in sink, got %q", string(sinkData))
	}

	cancel()
	if err := <-runDone; err != nil {
		t.Fatalf("Run error: %v", err)
	}

	if renewAttempts.Load() < 1 {
		t.Fatalf("expected at least 1 renew attempt before fallback, got %d", renewAttempts.Load())
	}

	// WithRemoveSinkOnExit(true) should remove the sink file on clean shutdown.
	if _, err := os.Stat(sinkPath); !os.IsNotExist(err) {
		t.Fatalf("expected sink file to be removed on exit, stat err = %v", err)
	}
}

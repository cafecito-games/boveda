// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/internal/crypto"
	"github.com/cafecito-games/boveda/internal/model"
	"github.com/cafecito-games/boveda/internal/storage"
	"github.com/cafecito-games/boveda/internal/telemetry"
	"github.com/cafecito-games/boveda/internal/vault"
)

func TestEndToEndObserveTelemetryAndRedaction(t *testing.T) {
	t.Parallel()

	var (
		mu        sync.Mutex
		envelopes []string
	)
	observeIngest := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		envelopes = append(envelopes, string(body))
		mu.Unlock()
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte(`{"id":"ok"}`))
	}))
	defer observeIngest.Close()

	key, err := crypto.GenerateKey()
	require.NoError(t, err)

	cfg := config.Config{
		Server: config.ServerConfig{
			WorkloadListen:      "127.0.0.1:8443",
			AdminListen:         "127.0.0.1:8444",
			PublicURL:           "https://boveda.example.com",
			RateLimitPerMin:     600,
			MaxBodyBytes:        1 << 20,
			DefaultVersionLimit: 10,
			ShutdownTimeout:     5 * time.Second,
		},
		Storage: config.StorageConfig{
			Driver: "memory",
			KEK:    hex.EncodeToString(key),
			KEKID:  "kek-v1",
		},
		Auth: config.AuthConfig{
			BootstrapAdminToken: testBootstrapToken,
			DefaultTokenTTL:     15 * time.Minute,
			DefaultMaxTTL:       2 * time.Hour,
		},
		Audit: config.AuditConfig{
			RingSize:       500,
			FlushInterval:  time.Hour,
			FlushBatchSize: 500,
		},
		Observe: config.ObserveConfig{
			Enabled:       true,
			Endpoint:      observeIngest.URL,
			ProjectID:     "boveda",
			ProjectKey:    "obs_pub_secret_key",
			Service:       "boveda",
			ServerID:      "vault-test-1",
			Environment:   "test",
			Release:       "boveda@test",
			FlushInterval: 20 * time.Millisecond,
		},
	}

	var localLogs bytes.Buffer
	localHandler := slog.NewJSONHandler(&localLogs, &slog.HandlerOptions{Level: slog.LevelDebug})

	tel, err := telemetry.New(cfg.Observe, telemetry.Options{
		HTTPClient:  observeIngest.Client(),
		ErrorLogger: slog.New(localHandler),
	})
	require.NoError(t, err)
	require.True(t, tel.Enabled())

	logger := tel.NewLogger(localHandler, telemetry.LoggerOptions{
		ObserveLevel: slog.LevelInfo,
	})

	store := telemetry.WrapStore(storage.NewMemoryStore("obs-e2e"), tel, logger)
	vaultEngine, err := vault.Open(context.Background(), vault.Options{
		Config:    cfg,
		Store:     store,
		Version:   "v1.0.0-test",
		Logger:    logger,
		Telemetry: tel,
	})
	require.NoError(t, err)

	srv, err := New(vaultEngine, cfg, logger, WithTelemetry(tel))
	require.NoError(t, err)

	adminHTTP := httptest.NewServer(srv.AdminHandler())
	defer adminHTTP.Close()
	workloadHTTP := httptest.NewServer(srv.WorkloadHandler())
	defer workloadHTTP.Close()

	client := adminHTTP.Client()

	// Create project and environment on admin listener
	resp, _ := doJSONRequest(t, client, http.MethodPost, adminHTTP.URL+"/v1/admin/projects", testBootstrapToken, model.CreateProjectRequest{
		Slug:         "uzir",
		Environments: []string{"prod"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	// Create Universal Auth identity + client secret
	resp, body := doJSONRequest(t, client, http.MethodPost, adminHTTP.URL+"/v1/admin/identities", testBootstrapToken, model.CreateIdentityRequest{
		ID:           "game-server",
		Name:         "Game Server",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"uzir"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead, model.ActionWrite, model.ActionList},
			},
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	createdID := decodeResponse[model.Identity](t, body)

	resp, body = doJSONRequest(t, client, http.MethodPost, adminHTTP.URL+"/v1/admin/identities/"+createdID.ID+"/secrets", testBootstrapToken, model.CreateClientSecretRequest{
		Description: "test-secret",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	clientSecret := decodeResponse[model.CreateClientSecretResponse](t, body)

	// Login via Universal Auth on workload listener with an explicit inbound W3C traceparent
	inboundTraceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	loginReqBody := `{"client_id":"game-server","client_secret":"` + clientSecret.ClientSecret + `"}`
	loginReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, workloadHTTP.URL+"/v1/auth/universal/login", strings.NewReader(loginReqBody))
	require.NoError(t, err)
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("traceparent", "00-"+inboundTraceID+"-00f067aa0ba902b7-01")
	loginResp, err := client.Do(loginReq)
	require.NoError(t, err)
	loginBytes, err := io.ReadAll(loginResp.Body)
	require.NoError(t, err)
	_ = loginResp.Body.Close()
	require.Equal(t, http.StatusOK, loginResp.StatusCode)
	tokenResp := decodeResponse[model.TokenResponse](t, loginBytes)

	// Write and read a sensitive secret value
	secretPayload := "SUPER_SENSITIVE_DATABASE_PASSWORD_999111"
	resp, _ = doJSONRequest(t, client, http.MethodPut, workloadHTTP.URL+"/v1/projects/uzir/envs/prod/secrets/DB_PASSWORD", tokenResp.AccessToken, model.PutSecretRequest{
		Path:  "/",
		Value: secretPayload,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)

	resp, _ = doJSONRequest(t, client, http.MethodGet, workloadHTTP.URL+"/v1/projects/uzir/envs/prod/secrets/DB_PASSWORD?path=/", tokenResp.AccessToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Trigger a policy denial
	resp, _ = doJSONRequest(t, client, http.MethodDelete, workloadHTTP.URL+"/v1/projects/uzir/envs/prod/secrets/DB_PASSWORD?path=/", tokenResp.AccessToken, nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)

	// Collect periodic gauges
	srv.CollectMetrics(context.Background(), tel)

	// Close vault (flushes audit archive) and shutdown telemetry
	require.NoError(t, vaultEngine.Close(context.Background()))
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, tel.Shutdown(shutdownCtx))

	stats := tel.Stats()
	assert.Positive(t, stats.Sent)
	assert.Zero(t, stats.Failed)

	mu.Lock()
	allWire := strings.Join(envelopes, "\n")
	mu.Unlock()

	// Verify key metrics across all subsystems
	assert.Contains(t, allWire, "boveda.http.requests")
	assert.Contains(t, allWire, "boveda.http.request.duration_ms")
	assert.Contains(t, allWire, "boveda.http.requests_in_flight")
	assert.Contains(t, allWire, "boveda.http.response_bytes")
	assert.Contains(t, allWire, "boveda.storage.operations")
	assert.Contains(t, allWire, "boveda.storage.operation.duration_ms")
	assert.Contains(t, allWire, "boveda.auth.attempts")
	assert.Contains(t, allWire, "boveda.auth.tokens.issued")
	assert.Contains(t, allWire, "boveda.policy.evaluations")
	assert.Contains(t, allWire, "boveda.vault.operations")
	assert.Contains(t, allWire, "boveda.vault.hydration.duration_ms")
	assert.Contains(t, allWire, "boveda.vault.projects")
	assert.Contains(t, allWire, "boveda.vault.secrets")
	assert.Contains(t, allWire, "boveda.audit.flush.events")

	// Verify structured logs & inbound W3C trace propagation
	assert.Contains(t, allWire, "http request")
	assert.Contains(t, allWire, "vault audit event")
	assert.Contains(t, allWire, "vault hydrated")
	assert.Contains(t, allWire, inboundTraceID)
	assert.Contains(t, allWire, "/v1/projects/{project}/envs/{env}/secrets/{name}")

	// Verify zero secret leakage into Observe envelopes or local logs
	for _, sensitive := range []string{secretPayload, clientSecret.ClientSecret, tokenResp.AccessToken, testBootstrapToken, "obs_pub_secret_key"} {
		assert.NotContains(t, allWire, sensitive, "sensitive material leaked into Observe telemetry")
		assert.NotContains(t, localLogs.String(), sensitive, "sensitive material leaked into local logs")
	}
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cafecito-games/observe/sdk/go/observetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

func TestEndToEndObserveTelemetryAndRedaction(t *testing.T) {
	t.Parallel()

	recorder := observetest.NewServer(t)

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
			Endpoint:      recorder.URL(),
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

	// Verify typed metrics across all subsystems
	metrics := recorder.Metrics()
	metricNames := make(map[string]bool, len(metrics))
	for _, metric := range metrics {
		metricNames[metric.Name] = true
	}
	for _, expectedMetric := range []string{
		"boveda.http.requests",
		"boveda.http.request.duration_ms",
		"boveda.http.requests_in_flight",
		"boveda.http.response_bytes",
		"boveda.storage.operations",
		"boveda.storage.operation.duration_ms",
		"boveda.auth.attempts",
		"boveda.auth.tokens.issued",
		"boveda.policy.evaluations",
		"boveda.vault.operations",
		"boveda.vault.hydration.duration_ms",
		"boveda.vault.projects",
		"boveda.vault.secrets",
		"boveda.audit.flush.events",
	} {
		assert.True(t, metricNames[expectedMetric], "missing metric %q", expectedMetric)
	}

	// Verify typed structured logs
	logs := recorder.Logs()
	logMessages := make(map[string]bool, len(logs))
	for _, entry := range logs {
		logMessages[entry.Message] = true
	}
	assert.True(t, logMessages["http request"])
	assert.True(t, logMessages["vault audit event"])
	assert.True(t, logMessages["vault hydrated"])

	// Verify typed transactions: inbound W3C traceparent propagation and low-cardinality route naming via Span.SetName
	transactions := recorder.Transactions()
	foundPropagatedLogin := false
	foundSecretPutRoute := false
	for _, tx := range transactions {
		if tx.TraceID == inboundTraceID && tx.Name == "POST /v1/auth/universal/login" {
			foundPropagatedLogin = true
		}
		if tx.Name == "PUT /v1/projects/{project}/envs/{env}/secrets/{name}" {
			foundSecretPutRoute = true
		}
	}
	assert.True(t, foundPropagatedLogin, "expected login transaction to join inbound traceparent %q", inboundTraceID)
	assert.True(t, foundSecretPutRoute, "expected low-cardinality route name set via Span.SetName")

	// Verify zero secret leakage across all recorded telemetry and local logs
	telemetryDump, err := json.Marshal(struct {
		Metrics      []observetest.RecordedMetric
		Logs         []observetest.RecordedLog
		Transactions []observetest.RecordedTransaction
		Errors       []observetest.RecordedError
	}{
		Metrics:      metrics,
		Logs:         logs,
		Transactions: transactions,
		Errors:       recorder.Errors(),
	})
	require.NoError(t, err)
	for _, sensitive := range []string{secretPayload, clientSecret.ClientSecret, tokenResp.AccessToken, testBootstrapToken, "obs_pub_secret_key"} {
		assert.NotContains(t, string(telemetryDump), sensitive, "sensitive material leaked into Observe telemetry")
		assert.NotContains(t, localLogs.String(), sensitive, "sensitive material leaked into local logs")
	}
}

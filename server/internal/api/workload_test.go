// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/api"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

const testBootstrapAdminToken = "bvd_test_bootstrap_admin_token_0123456789abcdef"

type workloadTestHarness struct {
	vault       *vault.Vault
	adminCaller *vault.Caller
	workloadMux *http.ServeMux
	workloadAPI huma.API
	handler     http.Handler
}

func newWorkloadTestHarness(t *testing.T, listener model.ListenerKind, store storage.Store) *workloadTestHarness {
	t.Helper()

	if store == nil {
		store = storage.NewMemoryStore("api-test")
	}

	kek, err := crypto.GenerateKey()
	require.NoError(t, err)

	cfg := config.Config{
		Server: config.ServerConfig{
			WorkloadListen:      "127.0.0.1:8443",
			AdminListen:         "127.0.0.1:8444",
			RateLimitPerMin:     600,
			MaxBodyBytes:        1 << 20,
			DefaultVersionLimit: 10,
			ShutdownTimeout:     5 * time.Second,
		},
		Storage: config.StorageConfig{
			Driver: "memory",
			KEK:    hex.EncodeToString(kek),
			KEKID:  "kek-v1",
		},
		Auth: config.AuthConfig{
			BootstrapAdminToken: testBootstrapAdminToken,
			DefaultTokenTTL:     15 * time.Minute,
			DefaultMaxTTL:       2 * time.Hour,
		},
		Audit: config.AuditConfig{
			RingSize:       200,
			FlushInterval:  time.Hour,
			FlushBatchSize: 200,
		},
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	vaultEngine, err := vault.Open(context.Background(), vault.Options{
		Config:  cfg,
		Store:   store,
		Version: "v1.2.3-test",
		Logger:  logger,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = vaultEngine.Close(context.Background())
	})

	adminCaller, err := vaultEngine.AuthenticateBearer(context.Background(), testBootstrapAdminToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)

	mux := http.NewServeMux()
	humaAPI := api.NewWorkloadAPI(mux)
	api.RegisterWorkloadOperations(humaAPI, api.Dependencies{
		Vault:  vaultEngine,
		Logger: logger,
	}, listener)

	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		ctx := api.WithRequestID(request.Context(), "req_api_test")
		ctx = api.WithSourceIP(ctx, "127.0.0.1")
		if authHeader := strings.TrimSpace(request.Header.Get("Authorization")); authHeader != "" {
			if scheme, token, found := strings.Cut(authHeader, " "); found && strings.EqualFold(scheme, "Bearer") {
				if caller, authErr := vaultEngine.AuthenticateBearer(ctx, strings.TrimSpace(token), listener, "127.0.0.1"); authErr == nil {
					caller.RequestID = "req_api_test"
					ctx = api.WithCaller(ctx, caller)
				}
			}
		}
		mux.ServeHTTP(writer, request.WithContext(ctx))
	})

	return &workloadTestHarness{
		vault:       vaultEngine,
		adminCaller: adminCaller,
		workloadMux: mux,
		workloadAPI: humaAPI,
		handler:     handler,
	}
}

func (h *workloadTestHarness) doRequest(t *testing.T, method, target, bearerToken string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		bodyReader = bytes.NewReader(encoded)
	}
	request := httptest.NewRequest(method, target, bodyReader)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		request.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	recorder := httptest.NewRecorder()
	h.handler.ServeHTTP(recorder, request)
	return recorder
}

type failingPingStore struct {
	storage.Store
	failPing bool
}

func (s *failingPingStore) Ping(ctx context.Context) error {
	if s.failPing {
		return errors.New("backend unreachable")
	}
	return s.Store.Ping(ctx)
}

func TestWorkloadHealthOperations(t *testing.T) {
	t.Parallel()

	store := &failingPingStore{Store: storage.NewMemoryStore("health-test")}
	harness := newWorkloadTestHarness(t, model.ListenerWorkload, store)

	// GET /v1/healthz
	rec := harness.doRequest(t, http.MethodGet, "/v1/healthz", "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var health model.HealthResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &health))
	assert.Equal(t, "ok", health.Status)
	assert.Equal(t, model.ListenerWorkload, health.Listener)
	assert.Equal(t, "v1.2.3-test", health.Version)

	// GET /v1/readyz (healthy)
	rec = harness.doRequest(t, http.MethodGet, "/v1/readyz", "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &health))
	assert.Equal(t, "ready", health.Status)
	assert.Equal(t, model.ListenerWorkload, health.Listener)

	// GET /v1/readyz (storage unavailable -> 503 unavailable)
	store.failPing = true
	rec = harness.doRequest(t, http.MethodGet, "/v1/readyz", "", nil)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	var errResp model.ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	assert.Equal(t, "unavailable", errResp.Code)
	assert.Equal(t, "storage backend unavailable", errResp.Error)
	assert.Equal(t, "req_api_test", errResp.RequestID)
}

func TestWorkloadAuthOperations(t *testing.T) {
	t.Parallel()

	harness := newWorkloadTestHarness(t, model.ListenerWorkload, nil)
	ctx := context.Background()

	identity, err := harness.vault.CreateIdentity(ctx, harness.adminCaller, model.CreateIdentityRequest{
		ID:           "worker-api-test",
		Name:         "Worker API Test",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"*"},
				Environments: []string{"*"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead, model.ActionList},
			},
		},
	})
	require.NoError(t, err)

	secret, err := harness.vault.CreateClientSecret(ctx, harness.adminCaller, identity.ID, model.CreateClientSecretRequest{
		Description: "test-secret",
	})
	require.NoError(t, err)

	// POST /v1/auth/universal/login
	rec := harness.doRequest(t, http.MethodPost, "/v1/auth/universal/login", "", model.LoginUniversalRequest{
		ClientID:     secret.ClientID,
		ClientSecret: secret.ClientSecret,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var tokenResp model.TokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tokenResp))
	assert.NotEmpty(t, tokenResp.AccessToken)
	assert.Equal(t, "Bearer", tokenResp.TokenType)
	assert.Equal(t, identity.ID, tokenResp.IdentityID)

	// GET /v1/auth/whoami (unauthenticated -> 401)
	rec = harness.doRequest(t, http.MethodGet, "/v1/auth/whoami", "", nil)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	var errResp model.ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	assert.Equal(t, "unauthorized", errResp.Code)

	// GET /v1/auth/whoami (authenticated)
	rec = harness.doRequest(t, http.MethodGet, "/v1/auth/whoami", tokenResp.AccessToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var whoami model.WhoAmIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &whoami))
	assert.Equal(t, identity.ID, whoami.IdentityID)
	assert.Equal(t, model.ListenerWorkload, whoami.Listener)

	// POST /v1/auth/token/renew
	rec = harness.doRequest(t, http.MethodPost, "/v1/auth/token/renew", tokenResp.AccessToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var renewed model.TokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &renewed))
	assert.NotEmpty(t, renewed.AccessToken)
	assert.Equal(t, identity.ID, renewed.IdentityID)

	// POST /v1/auth/token/revoke
	rec = harness.doRequest(t, http.MethodPost, "/v1/auth/token/revoke", renewed.AccessToken, nil)
	require.Equal(t, http.StatusNoContent, rec.Code)
	assert.Empty(t, rec.Body.Bytes())

	// POST /v1/auth/oidc/login (unknown identity -> 401)
	rec = harness.doRequest(t, http.MethodPost, "/v1/auth/oidc/login", "", model.LoginOIDCRequest{
		IdentityID: "nonexistent-oidc",
		JWT:        "invalid.jwt.token",
	})
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	assert.Equal(t, "unauthorized", errResp.Code)
}

func TestWorkloadFolderOperations(t *testing.T) {
	t.Parallel()

	harness := newWorkloadTestHarness(t, model.ListenerAdmin, nil)
	ctx := context.Background()

	_, err := harness.vault.CreateProject(ctx, harness.adminCaller, model.CreateProjectRequest{
		Slug:         "platform",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)

	// POST /v1/projects/{project}/envs/{env}/folders -> 201
	rec := harness.doRequest(t, http.MethodPost, "/v1/projects/platform/envs/prod/folders", testBootstrapAdminToken, model.CreateFolderRequest{
		Path: "/services/auth",
	})
	require.Equal(t, http.StatusCreated, rec.Code)
	var created model.FolderInfo
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	assert.Equal(t, "/services/auth", created.Path)

	// GET /v1/projects/{project}/envs/{env}/folders?recursive=true -> 200
	rec = harness.doRequest(t, http.MethodGet, "/v1/projects/platform/envs/prod/folders?path=/&recursive=true", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var listed model.ListFoldersResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listed))
	assert.Equal(t, "platform", listed.Project)
	assert.Equal(t, "prod", listed.Environment)
	assert.NotEmpty(t, listed.Folders)

	// DELETE without path -> 400 invalid_input
	rec = harness.doRequest(t, http.MethodDelete, "/v1/projects/platform/envs/prod/folders", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp model.ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	assert.Equal(t, "invalid_input", errResp.Code)

	// DELETE non-empty folder without recursive -> 409 folder_not_empty
	rec = harness.doRequest(t, http.MethodDelete, "/v1/projects/platform/envs/prod/folders?path=/services&recursive=false", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusConflict, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	assert.Equal(t, "folder_not_empty", errResp.Code)

	// DELETE recursive -> 204
	rec = harness.doRequest(t, http.MethodDelete, "/v1/projects/platform/envs/prod/folders?path=/services&recursive=true", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusNoContent, rec.Code)
	assert.Empty(t, rec.Body.Bytes())
}

func TestWorkloadSecretOperations(t *testing.T) {
	t.Parallel()

	harness := newWorkloadTestHarness(t, model.ListenerAdmin, nil)
	ctx := context.Background()

	_, err := harness.vault.CreateProject(ctx, harness.adminCaller, model.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)

	// PUT secret v1 (with create_folders)
	rec := harness.doRequest(t, http.MethodPut, "/v1/projects/app/envs/prod/secrets/db_password", testBootstrapAdminToken, model.PutSecretRequest{
		Path:          "/backend",
		Value:         "v1-secret",
		CreateFolders: true,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var item model.SecretItem
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &item))
	assert.Equal(t, 1, item.Version)
	assert.Equal(t, "db_password", item.Name)
	assert.Equal(t, "/backend", item.Path)

	// PUT secret v2 with optimistic concurrency
	expectedVersion := 1
	rec = harness.doRequest(t, http.MethodPut, "/v1/projects/app/envs/prod/secrets/db_password", testBootstrapAdminToken, model.PutSecretRequest{
		Path:            "/backend",
		Value:           "v2-secret",
		ExpectedVersion: &expectedVersion,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &item))
	assert.Equal(t, 2, item.Version)

	// PUT secret with stale expected_version -> 409 version_conflict
	rec = harness.doRequest(t, http.MethodPut, "/v1/projects/app/envs/prod/secrets/db_password", testBootstrapAdminToken, model.PutSecretRequest{
		Path:            "/backend",
		Value:           "stale",
		ExpectedVersion: &expectedVersion,
	})
	require.Equal(t, http.StatusConflict, rec.Code)
	var errResp model.ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	assert.Equal(t, "version_conflict", errResp.Code)

	// GET secret latest & specific version
	rec = harness.doRequest(t, http.MethodGet, "/v1/projects/app/envs/prod/secrets/db_password?path=/backend", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &item))
	assert.Equal(t, "v2-secret", item.Value)

	rec = harness.doRequest(t, http.MethodGet, "/v1/projects/app/envs/prod/secrets/db_password?path=/backend&version=1", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &item))
	assert.Equal(t, "v1-secret", item.Value)

	// GET listSecrets
	rec = harness.doRequest(t, http.MethodGet, "/v1/projects/app/envs/prod/secrets?path=/&recursive=true&include_values=true", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var listed model.ListSecretsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listed))
	require.Len(t, listed.Secrets, 1)
	assert.Equal(t, "v2-secret", listed.Secrets[0].Value)

	// GET listSecretVersions
	rec = harness.doRequest(t, http.MethodGet, "/v1/projects/app/envs/prod/secrets/db_password/versions?path=/backend&include_values=true", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var versions model.ListSecretVersionsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &versions))
	assert.Equal(t, 2, versions.CurrentVersion)
	assert.Len(t, versions.Versions, 2)

	// POST rollbackSecret -> v3 with v1 value
	rec = harness.doRequest(t, http.MethodPost, "/v1/projects/app/envs/prod/secrets/db_password/rollback", testBootstrapAdminToken, model.RollbackSecretRequest{
		Path:          "/backend",
		TargetVersion: 1,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &item))
	assert.Equal(t, 3, item.Version)

	rec = harness.doRequest(t, http.MethodGet, "/v1/projects/app/envs/prod/secrets/db_password?path=/backend", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &item))
	assert.Equal(t, 3, item.Version)
	assert.Equal(t, "v1-secret", item.Value)

	// DELETE secret -> 204
	rec = harness.doRequest(t, http.MethodDelete, "/v1/projects/app/envs/prod/secrets/db_password?path=/backend", testBootstrapAdminToken, nil)
	require.Equal(t, http.StatusNoContent, rec.Code)
	assert.Empty(t, rec.Body.Bytes())
}

func TestWorkloadOpenAPIOperationIDs(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	humaAPI := api.NewWorkloadAPI(mux)
	api.RegisterWorkloadOperations(humaAPI, api.Dependencies{}, model.ListenerWorkload)

	spec := humaAPI.OpenAPI()
	require.NotNil(t, spec)

	gotIDs := make(map[string]bool)
	for _, pathItem := range spec.Paths {
		for _, op := range []*huma.Operation{
			pathItem.Get,
			pathItem.Post,
			pathItem.Put,
			pathItem.Patch,
			pathItem.Delete,
		} {
			if op != nil {
				gotIDs[op.OperationID] = true
			}
		}
	}

	expectedIDs := []string{
		"healthz",
		"readyz",
		"universalLogin",
		"oidcLogin",
		"renewToken",
		"revokeToken",
		"whoami",
		"listFolders",
		"createFolder",
		"deleteFolder",
		"listSecrets",
		"getSecret",
		"putSecret",
		"deleteSecret",
		"listSecretVersions",
		"rollbackSecret",
		"createPlan",
		"applyPlan",
	}

	assert.Len(t, gotIDs, len(expectedIDs))
	for _, id := range expectedIDs {
		assert.True(t, gotIDs[id], "missing expected workload OperationID %q", id)
	}
}

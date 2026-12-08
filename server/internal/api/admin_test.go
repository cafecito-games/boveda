// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/humatest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/api"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

const testBootstrapToken = "bootstrap-admin-api-test-token"

type adminTestFixture struct {
	vault  *vault.Vault
	caller *vault.Caller
	kekHex string
}

func newAdminTestFixture(t *testing.T, mutateConfig func(*config.Config)) *adminTestFixture {
	t.Helper()

	key, err := crypto.GenerateKey()
	require.NoError(t, err)
	kekHex := hex.EncodeToString(key)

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
			KEK:    kekHex,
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
	}
	if mutateConfig != nil {
		mutateConfig(&cfg)
	}

	vaultEngine, err := vault.Open(context.Background(), vault.Options{
		Config:  cfg,
		Store:   storage.NewMemoryStore("api-admin-test"),
		Version: "v1.0.0-test",
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, vaultEngine.Close(context.Background()))
	})

	caller, err := vaultEngine.AuthenticateBearer(context.Background(), testBootstrapToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)

	return &adminTestFixture{
		vault:  vaultEngine,
		caller: caller,
		kekHex: kekHex,
	}
}

func newAdminTestAPI(t *testing.T, vaultEngine *vault.Vault, listener model.ListenerKind, caller *vault.Caller, requestID string) humatest.TestAPI {
	t.Helper()

	_, testAPI := humatest.New(t, api.NewAdminConfig())
	testAPI.UseMiddleware(func(humaCtx huma.Context, next func(huma.Context)) {
		ctx := humaCtx.Context()
		if requestID != "" {
			ctx = api.WithRequestID(ctx, requestID)
		}
		ctx = api.WithSourceIP(ctx, "127.0.0.1")
		if caller != nil {
			ctx = api.WithCaller(ctx, caller)
		}
		next(huma.WithContext(humaCtx, ctx))
	})

	api.RegisterAdminOperations(testAPI, api.Dependencies{
		Vault:  vaultEngine,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, listener)
	return testAPI
}

func TestAdminOpenAPIOperationIDs(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	adminAPI := api.NewAdminAPI(mux)
	api.RegisterAdminOperations(adminAPI, api.Dependencies{}, model.ListenerAdmin)

	spec := adminAPI.OpenAPI()
	require.NotNil(t, spec)

	expected := map[string]struct {
		method string
		path   string
	}{
		"getAdminStatus":       {method: http.MethodGet, path: "/v1/admin/status"},
		"listProjects":         {method: http.MethodGet, path: "/v1/admin/projects"},
		"createProject":        {method: http.MethodPost, path: "/v1/admin/projects"},
		"getProject":           {method: http.MethodGet, path: "/v1/admin/projects/{project}"},
		"updateProject":        {method: http.MethodPatch, path: "/v1/admin/projects/{project}"},
		"deleteProject":        {method: http.MethodDelete, path: "/v1/admin/projects/{project}"},
		"createEnvironment":    {method: http.MethodPost, path: "/v1/admin/projects/{project}/envs"},
		"deleteEnvironment":    {method: http.MethodDelete, path: "/v1/admin/projects/{project}/envs/{env}"},
		"listIdentities":       {method: http.MethodGet, path: "/v1/admin/identities"},
		"createIdentity":       {method: http.MethodPost, path: "/v1/admin/identities"},
		"getIdentity":          {method: http.MethodGet, path: "/v1/admin/identities/{id}"},
		"updateIdentity":       {method: http.MethodPatch, path: "/v1/admin/identities/{id}"},
		"deleteIdentity":       {method: http.MethodDelete, path: "/v1/admin/identities/{id}"},
		"createClientSecret":   {method: http.MethodPost, path: "/v1/admin/identities/{id}/secrets"},
		"revokeClientSecret":   {method: http.MethodDelete, path: "/v1/admin/identities/{id}/secrets/{secret_id}"},
		"revokeIdentityTokens": {method: http.MethodPost, path: "/v1/admin/identities/{id}/revoke-tokens"},
		"checkPolicy":          {method: http.MethodPost, path: "/v1/admin/policies/check"},
		"simulateOIDC":         {method: http.MethodPost, path: "/v1/admin/oidc/simulate"},
		"queryAudit":           {method: http.MethodGet, path: "/v1/admin/audit"},
		"rekeyVault":           {method: http.MethodPost, path: "/v1/admin/rekey"},
		"exportBackup":         {method: http.MethodPost, path: "/v1/admin/backup"},
		"restoreBackup":        {method: http.MethodPost, path: "/v1/admin/restore"},
	}

	found := make(map[string]struct {
		method string
		path   string
	})
	for path, pathItem := range spec.Paths {
		ops := map[string]*huma.Operation{
			http.MethodGet:    pathItem.Get,
			http.MethodPost:   pathItem.Post,
			http.MethodPatch:  pathItem.Patch,
			http.MethodDelete: pathItem.Delete,
		}
		for method, op := range ops {
			if op == nil {
				continue
			}
			found[op.OperationID] = struct {
				method string
				path   string
			}{method: method, path: path}
			assert.NotEmpty(t, op.Security, "operation %s should declare bearerAuth security", op.OperationID)
		}
	}

	assert.Equal(t, expected, found)
}

func TestAdminOperationsEndToEnd(t *testing.T) {
	t.Parallel()

	fixture := newAdminTestFixture(t, nil)
	testAPI := newAdminTestAPI(t, fixture.vault, model.ListenerAdmin, fixture.caller, "req_admin_e2e")

	// Status
	resp := testAPI.Get("/v1/admin/status")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var status model.VaultStatusResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &status))
	assert.Equal(t, "kek-v1", status.ActiveKEKID)
	assert.Equal(t, "memory", status.StorageDriver)

	// Projects CRUD + Environments
	resp = testAPI.Post("/v1/admin/projects", model.CreateProjectRequest{
		Slug:         "platform",
		DisplayName:  "Platform",
		Environments: []string{"prod"},
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	resp = testAPI.Get("/v1/admin/projects")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var listedProjects model.ListProjectsResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &listedProjects))
	require.Len(t, listedProjects.Projects, 1)
	assert.Equal(t, "platform", listedProjects.Projects[0].Slug)

	resp = testAPI.Get("/v1/admin/projects/platform")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var fetchedProject model.Project
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &fetchedProject))
	assert.Equal(t, "Platform", fetchedProject.DisplayName)

	updatedName := "Platform Core"
	resp = testAPI.Patch("/v1/admin/projects/platform", model.UpdateProjectRequest{
		DisplayName: &updatedName,
	})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &fetchedProject))
	assert.Equal(t, updatedName, fetchedProject.DisplayName)

	resp = testAPI.Post("/v1/admin/projects/platform/envs", model.CreateEnvironmentRequest{
		Slug:        "staging",
		Description: "Staging tier",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	resp = testAPI.Delete("/v1/admin/projects/platform/envs/staging")
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())

	// Identities CRUD + Client secrets (empty body and JSON body) + Revoke tokens
	resp = testAPI.Post("/v1/admin/identities", model.CreateIdentityRequest{
		ID:           "svc-runner",
		Name:         "Service Runner",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"platform"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead},
			},
		},
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	resp = testAPI.Get("/v1/admin/identities")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var listedIdentities model.ListIdentitiesResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &listedIdentities))
	require.Len(t, listedIdentities.Identities, 1)

	resp = testAPI.Get("/v1/admin/identities/svc-runner")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	updatedDesc := "Updated description"
	resp = testAPI.Patch("/v1/admin/identities/svc-runner", model.UpdateIdentityRequest{
		Description: &updatedDesc,
	})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var updatedIdentity model.Identity
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &updatedIdentity))
	assert.Equal(t, updatedDesc, updatedIdentity.Description)

	// Create client secret with empty body (no Content-Type)
	resp = testAPI.Post("/v1/admin/identities/svc-runner/secrets")
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var secretEmptyBody model.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &secretEmptyBody))
	assert.NotEmpty(t, secretEmptyBody.SecretID)

	// Create client secret with JSON body
	resp = testAPI.Post("/v1/admin/identities/svc-runner/secrets", model.CreateClientSecretRequest{
		Description: "named-secret",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var secretWithBody model.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &secretWithBody))
	assert.Equal(t, "named-secret", secretWithBody.Description)

	resp = testAPI.Delete("/v1/admin/identities/svc-runner/secrets/" + secretEmptyBody.SecretID)
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())

	resp = testAPI.Post("/v1/admin/identities/svc-runner/revoke-tokens")
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())

	// Policy check
	resp = testAPI.Post("/v1/admin/policies/check", model.PolicyCheckRequest{
		IdentityID:  "svc-runner",
		Action:      model.ActionRead,
		Project:     "platform",
		Environment: "prod",
		Path:        "/app",
		Listener:    model.ListenerWorkload,
	})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var policyResult model.PolicyCheckResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &policyResult))
	assert.True(t, policyResult.Allowed)

	// OIDC simulate
	resp = testAPI.Post("/v1/admin/identities", model.CreateIdentityRequest{
		ID:       "ci-oidc",
		Name:     "CI OIDC",
		AuthType: model.AuthTypeOIDC,
		OIDC: &model.OIDCConfig{
			Issuer:   "https://token.actions.githubusercontent.com",
			Audience: "https://boveda.example.com",
			Claims: map[string][]string{
				"repository": {"cafecito-games/boveda"},
			},
		},
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	resp = testAPI.Post("/v1/admin/oidc/simulate", model.OIDCSimulateRequest{
		IdentityID: "ci-oidc",
		Claims: map[string]any{
			"iss":        "https://token.actions.githubusercontent.com",
			"aud":        "https://boveda.example.com",
			"repository": "cafecito-games/boveda",
		},
	})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var oidcResult model.OIDCSimulateResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &oidcResult))
	assert.True(t, oidcResult.Allowed)

	// Backup export & restore (raw binary bytes without Content-Type)
	resp = testAPI.Post("/v1/admin/backup")
	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, "application/octet-stream", resp.Header().Get("Content-Type"))
	bundle := resp.Body.Bytes()
	require.NotEmpty(t, bundle)
	assert.Equal(t, strconv.Itoa(len(bundle)), resp.Header().Get("Content-Length"))

	resp = testAPI.Delete("/v1/admin/projects/platform")
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())

	resp = testAPI.Post("/v1/admin/restore", bytes.NewReader(bundle))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var restoreResp map[string]string
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &restoreResp))
	assert.Equal(t, "restored", restoreResp["status"])

	// Project is back after restore
	resp = testAPI.Get("/v1/admin/projects/platform")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	// Rekey
	newKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	resp = testAPI.Post("/v1/admin/rekey", model.RekeyRequest{
		NewKEK:    hex.EncodeToString(newKey),
		NewKEKID:  "kek-v2",
		RewrapAll: true,
	})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var rekeyResp model.RekeyResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &rekeyResp))
	assert.Equal(t, "kek-v2", rekeyResp.ActiveKEKID)

	// Delete identity
	resp = testAPI.Delete("/v1/admin/identities/svc-runner")
	require.Equal(t, http.StatusNoContent, resp.Code, resp.Body.String())
}

func TestAdminMissingCallerReturnsUnauthorizedWireError(t *testing.T) {
	t.Parallel()

	fixture := newAdminTestFixture(t, nil)
	unauthenticatedAPI := newAdminTestAPI(t, fixture.vault, model.ListenerAdmin, nil, "req_unauth_1")

	resp := unauthenticatedAPI.Get("/v1/admin/status")
	require.Equal(t, http.StatusUnauthorized, resp.Code)
	assert.Equal(t, "application/json", resp.Header().Get("Content-Type"))

	var errBody model.ErrorResponse
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &errBody))
	assert.Equal(t, "unauthorized", errBody.Code)
	assert.Equal(t, "req_unauth_1", errBody.RequestID)
	assert.NotEmpty(t, errBody.Error)
}

func TestAdminListenerKindPropagation(t *testing.T) {
	t.Parallel()

	t.Run("private_only admin denied on workload listener and allowed on admin listener", func(t *testing.T) {
		t.Parallel()

		fixture := newAdminTestFixture(t, func(cfg *config.Config) {
			cfg.Server.AllowAdminOnWorkload = true
		})

		privateAdminCaller := &vault.Caller{
			Identity: &model.Identity{
				ID:           "priv-admin",
				Name:         "Private Admin",
				AuthType:     model.AuthTypeAdmin,
				IsAdmin:      true,
				NetworkScope: model.NetworkScopePrivateOnly,
			},
			AuthMethod: "universal_auth",
			// Intentionally set to admin to verify RegisterAdminOperations overrides
			// caller.Listener with the registered listener kind.
			Listener: model.ListenerAdmin,
			SourceIP: "127.0.0.1",
		}

		workloadAPI := newAdminTestAPI(t, fixture.vault, model.ListenerWorkload, privateAdminCaller, "req_priv_wl")
		workloadResp := workloadAPI.Get("/v1/admin/status")
		require.Equal(t, http.StatusForbidden, workloadResp.Code, workloadResp.Body.String())
		var errBody model.ErrorResponse
		require.NoError(t, json.Unmarshal(workloadResp.Body.Bytes(), &errBody))
		assert.Equal(t, "forbidden", errBody.Code)
		assert.Equal(t, "req_priv_wl", errBody.RequestID)

		adminAPI := newAdminTestAPI(t, fixture.vault, model.ListenerAdmin, privateAdminCaller, "req_priv_adm")
		adminResp := adminAPI.Get("/v1/admin/status")
		require.Equal(t, http.StatusOK, adminResp.Code, adminResp.Body.String())
	})

	t.Run("allow_admin_on_workload false denies admin operations on workload listener", func(t *testing.T) {
		t.Parallel()

		fixture := newAdminTestFixture(t, func(cfg *config.Config) {
			cfg.Server.AllowAdminOnWorkload = false
		})

		workloadAPI := newAdminTestAPI(t, fixture.vault, model.ListenerWorkload, fixture.caller, "req_no_admin_wl")
		workloadResp := workloadAPI.Get("/v1/admin/status")
		require.Equal(t, http.StatusForbidden, workloadResp.Code, workloadResp.Body.String())

		adminAPI := newAdminTestAPI(t, fixture.vault, model.ListenerAdmin, fixture.caller, "req_admin_ok")
		adminResp := adminAPI.Get("/v1/admin/status")
		require.Equal(t, http.StatusOK, adminResp.Code, adminResp.Body.String())
	})
}

func TestAdminAuditQueryParameterParsing(t *testing.T) {
	t.Parallel()

	fixture := newAdminTestFixture(t, nil)
	testAPI := newAdminTestAPI(t, fixture.vault, model.ListenerAdmin, fixture.caller, "req_audit_query")

	// Seed audit events by creating two projects.
	require.Equal(t, http.StatusCreated, testAPI.Post("/v1/admin/projects", model.CreateProjectRequest{Slug: "alpha"}).Code)
	require.Equal(t, http.StatusCreated, testAPI.Post("/v1/admin/projects", model.CreateProjectRequest{Slug: "beta"}).Code)

	tests := []struct {
		name           string
		query          string
		expectedStatus int
		expectedCode   string
		checkResponse  func(t *testing.T, response model.ListAuditResponse)
	}{
		{
			name:           "no filters returns events",
			query:          "",
			expectedStatus: http.StatusOK,
			checkResponse: func(t *testing.T, response model.ListAuditResponse) {
				t.Helper()
				assert.GreaterOrEqual(t, len(response.Events), 2)
			},
		},
		{
			name:           "positive integer limit caps result count",
			query:          "?limit=1",
			expectedStatus: http.StatusOK,
			checkResponse: func(t *testing.T, response model.ListAuditResponse) {
				t.Helper()
				assert.Len(t, response.Events, 1)
			},
		},
		{
			name:           "empty limit treated as omitted",
			query:          "?limit=",
			expectedStatus: http.StatusOK,
			checkResponse: func(t *testing.T, response model.ListAuditResponse) {
				t.Helper()
				assert.GreaterOrEqual(t, len(response.Events), 2)
			},
		},
		{
			name:           "zero limit rejected with 400 invalid_input",
			query:          "?limit=0",
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "negative limit rejected with 400 invalid_input",
			query:          "?limit=-5",
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "non-integer limit rejected with 400 invalid_input",
			query:          "?limit=abc",
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "float limit rejected with 400 invalid_input",
			query:          "?limit=1.5",
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "RFC3339 since and until accepted",
			query:          "?since=2020-01-01T00:00:00Z&until=2099-01-01T00:00:00Z",
			expectedStatus: http.StatusOK,
			checkResponse: func(t *testing.T, response model.ListAuditResponse) {
				t.Helper()
				assert.NotEmpty(t, response.Events)
			},
		},
		{
			name:           "RFC3339Nano since and timezone offset until accepted",
			query:          "?since=2020-01-01T00:00:00.123456789Z&until=2099-01-01T02:00:00%2B02:00",
			expectedStatus: http.StatusOK,
			checkResponse: func(t *testing.T, response model.ListAuditResponse) {
				t.Helper()
				assert.NotEmpty(t, response.Events)
			},
		},
		{
			name:           "invalid since timestamp rejected with 400 invalid_input",
			query:          "?since=not-a-timestamp",
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "date-only until timestamp rejected with 400 invalid_input",
			query:          "?until=2026-01-01",
			expectedStatus: http.StatusBadRequest,
			expectedCode:   "invalid_input",
		},
		{
			name:           "project, action, actor, and outcome filters narrow results with trimming",
			query:          "?project=%20alpha%20&action=%20project.create%20&outcome=%20allowed%20&actor=%20bootstrap-admin%20",
			expectedStatus: http.StatusOK,
			checkResponse: func(t *testing.T, response model.ListAuditResponse) {
				t.Helper()
				require.Len(t, response.Events, 1)
				assert.Equal(t, "alpha", response.Events[0].Project)
				assert.Equal(t, "project.create", response.Events[0].Action)
				assert.Equal(t, "allowed", response.Events[0].Outcome)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := testAPI.Get("/v1/admin/audit" + tc.query)
			require.Equal(t, tc.expectedStatus, resp.Code, "GET /v1/admin/audit%s body=%s", tc.query, resp.Body.String())

			if tc.expectedStatus >= http.StatusBadRequest {
				var errBody model.ErrorResponse
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &errBody))
				assert.Equal(t, tc.expectedCode, errBody.Code)
				assert.Equal(t, "req_audit_query", errBody.RequestID)
				return
			}

			var parsed model.ListAuditResponse
			require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &parsed))
			if tc.checkResponse != nil {
				tc.checkResponse(t, parsed)
			}
		})
	}
}

func TestAdminRestoreMaxBytesReturns413(t *testing.T) {
	t.Parallel()

	fixture := newAdminTestFixture(t, nil)
	mux := http.NewServeMux()
	adminAPI := api.NewAdminAPI(mux)
	api.RegisterAdminOperations(adminAPI, api.Dependencies{
		Vault:  fixture.vault,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, model.ListenerAdmin)

	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		ctx := api.WithRequestID(request.Context(), "req_restore_413")
		ctx = api.WithCaller(ctx, fixture.caller)
		request.Body = http.MaxBytesReader(writer, request.Body, 16)
		mux.ServeHTTP(writer, request.WithContext(ctx))
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/admin/restore", bytes.NewReader(bytes.Repeat([]byte("x"), 64)))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)

	require.Equal(t, http.StatusRequestEntityTooLarge, recorder.Code, recorder.Body.String())
	var errBody model.ErrorResponse
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &errBody))
	assert.Equal(t, "request_too_large", errBody.Code)
	assert.Equal(t, "req_restore_413", errBody.RequestID)
}

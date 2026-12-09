// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/api"
	"github.com/cafecito-games/boveda/server/internal/auth"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

const (
	fixtureBootstrapAdminToken = "bvd_fixture_bootstrap_admin_token_0000000000000000"
	fixtureRequestID           = "req_fixture_001"
	fixtureVersion             = "v1.0.0-fixture"
	fixtureTimestamp           = "2026-01-15T12:00:00Z"
	fixtureExpiresAt           = "2026-01-15T12:15:00Z"
	fixtureMaxExpiresAt        = "2026-01-15T14:00:00Z"
	fixtureAccessToken         = "bvd_tok_fixture_example_token_0000000000000000"
	fixtureClientSecret        = "bvd_cs_fixture_example_secret_0000000000000000"
	fixtureClientSecretPrefix  = "bvd_cs_fixt"
	fixtureClientSecretID      = "csec_fixture_01"
)

var updateFixtures = flag.Bool("update-fixtures", false, "regenerate committed contract fixtures in api/testdata/fixtures")

func shouldUpdateFixtures() bool {
	if *updateFixtures {
		return true
	}
	raw := strings.TrimSpace(os.Getenv("BOVEDA_UPDATE_FIXTURES"))
	return raw == "1" || strings.EqualFold(raw, "true")
}

func contractFixturesDir(t *testing.T) string {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	require.True(t, ok, "resolve current test file path")
	return filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "api", "testdata", "fixtures"))
}

type contractFixtureHarness struct {
	vault           *vault.Vault
	store           *failingPingStore
	workloadHandler http.Handler
	adminHandler    http.Handler
	captured        map[string][]byte
}

func newContractFixtureHarness(t *testing.T, oidcVerifier *auth.OIDCVerifier) *contractFixtureHarness {
	t.Helper()

	store := &failingPingStore{Store: storage.NewMemoryStore("contract-fixtures")}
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
			KEK:    strings.Repeat("ab", 32),
			KEKID:  "kek-v1",
		},
		Auth: config.AuthConfig{
			BootstrapAdminToken: fixtureBootstrapAdminToken,
			DefaultTokenTTL:     15 * time.Minute,
			DefaultMaxTTL:       2 * time.Hour,
		},
		Audit: config.AuditConfig{
			RingSize:       500,
			FlushInterval:  time.Hour,
			FlushBatchSize: 500,
		},
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	vaultEngine, err := vault.Open(context.Background(), vault.Options{
		Config:       cfg,
		Store:        store,
		Version:      fixtureVersion,
		Logger:       logger,
		OIDCVerifier: oidcVerifier,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, vaultEngine.Close(context.Background()))
	})

	deps := api.Dependencies{
		Vault:  vaultEngine,
		Logger: logger,
	}

	workloadMux := http.NewServeMux()
	workloadAPI := api.NewWorkloadAPI(workloadMux)
	api.RegisterWorkloadOperations(workloadAPI, deps, model.ListenerWorkload)

	adminMux := http.NewServeMux()
	adminAPI := api.NewAdminAPI(adminMux)
	api.RegisterAdminOperations(adminAPI, deps, model.ListenerAdmin)

	wrap := func(mux *http.ServeMux, listener model.ListenerKind) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			ctx := api.WithRequestID(request.Context(), fixtureRequestID)
			ctx = api.WithSourceIP(ctx, "127.0.0.1")
			if authHeader := strings.TrimSpace(request.Header.Get("Authorization")); authHeader != "" {
				if scheme, token, found := strings.Cut(authHeader, " "); found && strings.EqualFold(scheme, "Bearer") {
					if caller, authErr := vaultEngine.AuthenticateBearer(ctx, strings.TrimSpace(token), listener, "127.0.0.1"); authErr == nil {
						caller.RequestID = fixtureRequestID
						ctx = api.WithCaller(ctx, caller)
					}
				}
			}
			mux.ServeHTTP(writer, request.WithContext(ctx))
		})
	}

	return &contractFixtureHarness{
		vault:           vaultEngine,
		store:           store,
		workloadHandler: wrap(workloadMux, model.ListenerWorkload),
		adminHandler:    wrap(adminMux, model.ListenerAdmin),
		captured:        make(map[string][]byte),
	}
}

func (h *contractFixtureHarness) doJSON(
	t *testing.T,
	handler http.Handler,
	method string,
	target string,
	bearerToken string,
	body any,
) *httptest.ResponseRecorder {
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
	handler.ServeHTTP(recorder, request)
	return recorder
}

func (h *contractFixtureHarness) capture(t *testing.T, name string, recorder *httptest.ResponseRecorder, expectedStatus int) {
	t.Helper()

	require.Equal(t, expectedStatus, recorder.Code, "fixture %s unexpected status: body=%s", name, recorder.Body.String())
	assert.True(
		t,
		strings.HasPrefix(recorder.Header().Get("Content-Type"), "application/json"),
		"fixture %s expected application/json content type, got %q",
		name,
		recorder.Header().Get("Content-Type"),
	)
	require.NotContains(t, h.captured, name, "duplicate fixture name %q", name)

	formatted := normalizeAndFormatFixture(t, name, recorder.Body.Bytes())
	h.captured[name] = formatted
}

func normalizeAndFormatFixture(t *testing.T, fixtureName string, rawBody []byte) []byte {
	t.Helper()

	decoder := json.NewDecoder(bytes.NewReader(rawBody))
	decoder.UseNumber()

	var decoded any
	require.NoError(t, decoder.Decode(&decoded), "fixture %s returned invalid JSON: %s", fixtureName, string(rawBody))

	normalized := normalizeFixtureNode(t, fixtureName, "", decoded)
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	require.NoError(t, encoder.Encode(normalized), "marshal normalized fixture %s", fixtureName)
	return buffer.Bytes()
}

func normalizeFixtureNode(t *testing.T, fixtureName, parentKey string, node any) any {
	t.Helper()

	switch typed := node.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, value := range typed {
			result[key] = normalizeFixtureField(t, fixtureName, parentKey, key, value)
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for index, item := range typed {
			normalizedItem := normalizeFixtureNode(t, fixtureName, parentKey, item)
			if itemMap, ok := normalizedItem.(map[string]any); ok {
				switch parentKey {
				case "client_secrets":
					if rawID, hasID := itemMap["id"].(string); hasID {
						assert.NotEmpty(t, rawID, "fixture %s client_secrets[%d].id should not be empty", fixtureName, index)
						itemMap["id"] = fmt.Sprintf("csec_fixture_%02d", index+1)
					}
				case "events":
					if rawID, hasID := itemMap["id"].(string); hasID {
						assert.NotEmpty(t, rawID, "fixture %s events[%d].id should not be empty", fixtureName, index)
						itemMap["id"] = fmt.Sprintf("aud_fixture_%02d", index+1)
					}
				}
			}
			result[index] = normalizedItem
		}
		return result
	default:
		return node
	}
}

func normalizeFixtureField(t *testing.T, fixtureName, parentKey, key string, value any) any {
	t.Helper()

	switch key {
	case "created_at", "updated_at", "revoked_at", "revoked_before", "timestamp", "last_audit_flush_at", "completed_at":
		if strVal, ok := value.(string); ok {
			assertValidTimestamp(t, fixtureName, key, strVal)
			return fixtureTimestamp
		}
	case "expires_at":
		if strVal, ok := value.(string); ok {
			assertValidTimestamp(t, fixtureName, key, strVal)
			return fixtureExpiresAt
		}
	case "max_expires_at":
		if strVal, ok := value.(string); ok {
			assertValidTimestamp(t, fixtureName, key, strVal)
			return fixtureMaxExpiresAt
		}
	case "access_token":
		if strVal, ok := value.(string); ok {
			assert.True(t, strings.HasPrefix(strVal, auth.TokenPrefix), "fixture %s access_token should start with %q", fixtureName, auth.TokenPrefix)
			return fixtureAccessToken
		}
	case "client_secret":
		if strVal, ok := value.(string); ok {
			assert.NotEmpty(t, strVal, "fixture %s client_secret should not be empty", fixtureName)
			return fixtureClientSecret
		}
	case "secret_id":
		if strVal, ok := value.(string); ok {
			assert.NotEmpty(t, strVal, "fixture %s secret_id should not be empty", fixtureName)
			return fixtureClientSecretID
		}
	case "prefix":
		if strVal, ok := value.(string); ok {
			assert.NotEmpty(t, strVal, "fixture %s prefix should not be empty", fixtureName)
			return fixtureClientSecretPrefix
		}
	case "uptime_seconds":
		if numVal, ok := value.(json.Number); ok {
			parsed, err := numVal.Int64()
			require.NoError(t, err, "fixture %s uptime_seconds should be integer", fixtureName)
			assert.GreaterOrEqual(t, parsed, int64(0))
			return json.Number("0")
		}
	}

	_ = parentKey
	return normalizeFixtureNode(t, fixtureName, key, value)
}

func assertValidTimestamp(t *testing.T, fixtureName, fieldName, raw string) {
	t.Helper()
	if _, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return
	}
	_, err := time.Parse(time.RFC3339, raw)
	require.NoError(t, err, "fixture %s field %s is not a valid RFC3339 timestamp: %q", fixtureName, fieldName, raw)
}

func captureOIDCLoginFixture(t *testing.T, destination map[string][]byte) {
	t.Helper()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	var issuerServer *httptest.Server
	issuerServer = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(writer).Encode(map[string]string{
				"issuer":   issuerServer.URL,
				"jwks_uri": issuerServer.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"keys": []map[string]string{
					{
						"kty": "OKP",
						"crv": "Ed25519",
						"use": "sig",
						"alg": "EdDSA",
						"kid": "fixture-kid-1",
						"x":   base64.RawURLEncoding.EncodeToString(publicKey),
					},
				},
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer issuerServer.Close()

	signJWT := func(claims map[string]any) string {
		headerJSON, marshalHeaderErr := json.Marshal(map[string]string{
			"alg": "EdDSA",
			"kid": "fixture-kid-1",
			"typ": "JWT",
		})
		require.NoError(t, marshalHeaderErr)
		payloadJSON, marshalPayloadErr := json.Marshal(claims)
		require.NoError(t, marshalPayloadErr)
		signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
		signature := ed25519.Sign(privateKey, []byte(signingInput))
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	}

	oidcHarness := newContractFixtureHarness(t, auth.NewOIDCVerifier(issuerServer.Client(), auth.OIDCEndpointPolicy{AllowInsecureHTTP: true}))

	createResp := oidcHarness.doJSON(t, oidcHarness.adminHandler, http.MethodPost, "/v1/admin/identities", fixtureBootstrapAdminToken, model.CreateIdentityRequest{
		ID:       "ci-oidc",
		Name:     "CI OIDC",
		AuthType: model.AuthTypeOIDC,
		OIDC: &model.OIDCConfig{
			Provider: "github",
			Issuer:   issuerServer.URL,
			Audience: "https://boveda.example.com",
			Claims: map[string][]string{
				"repository": {"cafecito-games/boveda"},
			},
		},
	})
	require.Equal(t, http.StatusCreated, createResp.Code, createResp.Body.String())

	nowUnix := time.Now().UTC().Unix()
	jwtToken := signJWT(map[string]any{
		"iss":        issuerServer.URL,
		"aud":        "https://boveda.example.com",
		"sub":        "repo:cafecito-games/boveda:ref:refs/heads/main",
		"repository": "cafecito-games/boveda",
		"iat":        nowUnix - 5,
		"exp":        nowUnix + 300,
	})

	loginResp := oidcHarness.doJSON(t, oidcHarness.workloadHandler, http.MethodPost, "/v1/auth/oidc/login", "", model.LoginOIDCRequest{
		IdentityID: "ci-oidc",
		JWT:        jwtToken,
	})
	oidcHarness.capture(t, "oidcLogin.ok", loginResp, http.StatusOK)
	destination["oidcLogin.ok"] = oidcHarness.captured["oidcLogin.ok"]
}

func TestContractFixtures(t *testing.T) {
	harness := newContractFixtureHarness(t, nil)

	// --- Health operations ---
	rec := harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/healthz", "", nil)
	harness.capture(t, "healthz.ok", rec, http.StatusOK)

	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/readyz", "", nil)
	harness.capture(t, "readyz.ok", rec, http.StatusOK)

	// --- Admin projects & environments ---
	rec = harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/projects", fixtureBootstrapAdminToken, model.CreateProjectRequest{
		Slug:         "platform",
		DisplayName:  "Platform",
		Description:  "Core platform services",
		Environments: []string{"prod"},
	})
	harness.capture(t, "createProject.ok", rec, http.StatusCreated)

	// Duplicate project -> 409 already_exists
	rec = harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/projects", fixtureBootstrapAdminToken, model.CreateProjectRequest{
		Slug: "platform",
	})
	harness.capture(t, "error.already_exists", rec, http.StatusConflict)

	rec = harness.doJSON(t, harness.adminHandler, http.MethodGet, "/v1/admin/projects", fixtureBootstrapAdminToken, nil)
	harness.capture(t, "listProjects.ok", rec, http.StatusOK)

	rec = harness.doJSON(t, harness.adminHandler, http.MethodGet, "/v1/admin/projects/platform", fixtureBootstrapAdminToken, nil)
	harness.capture(t, "getProject.ok", rec, http.StatusOK)

	updatedProjectName := "Platform Core"
	rec = harness.doJSON(t, harness.adminHandler, http.MethodPatch, "/v1/admin/projects/platform", fixtureBootstrapAdminToken, model.UpdateProjectRequest{
		DisplayName: &updatedProjectName,
	})
	harness.capture(t, "updateProject.ok", rec, http.StatusOK)

	rec = harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/projects/platform/envs", fixtureBootstrapAdminToken, model.CreateEnvironmentRequest{
		Slug:        "staging",
		Description: "Staging tier",
	})
	harness.capture(t, "createEnvironment.ok", rec, http.StatusCreated)

	// --- Admin identities & client secrets ---
	rec = harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/identities", fixtureBootstrapAdminToken, model.CreateIdentityRequest{
		ID:           "worker-demo",
		Name:         "Worker Demo",
		Description:  "Demo workload identity",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"platform"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionList, model.ActionRead, model.ActionWrite, model.ActionDelete},
			},
		},
	})
	harness.capture(t, "createIdentity.ok", rec, http.StatusCreated)

	rec = harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/identities/worker-demo/secrets", fixtureBootstrapAdminToken, model.CreateClientSecretRequest{
		Description: "fixture-client-secret",
	})
	harness.capture(t, "createClientSecret.ok", rec, http.StatusCreated)

	var createdSecret model.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &createdSecret))

	rec = harness.doJSON(t, harness.adminHandler, http.MethodGet, "/v1/admin/identities/worker-demo", fixtureBootstrapAdminToken, nil)
	harness.capture(t, "getIdentity.ok", rec, http.StatusOK)

	updatedIdentityDesc := "Demo workload identity (updated)"
	rec = harness.doJSON(t, harness.adminHandler, http.MethodPatch, "/v1/admin/identities/worker-demo", fixtureBootstrapAdminToken, model.UpdateIdentityRequest{
		Description: &updatedIdentityDesc,
	})
	harness.capture(t, "updateIdentity.ok", rec, http.StatusOK)

	// Create an OIDC identity with a clean canonical issuer for listIdentities and simulateOIDC.
	rec = harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/identities", fixtureBootstrapAdminToken, model.CreateIdentityRequest{
		ID:       "ci-oidc",
		Name:     "CI OIDC",
		AuthType: model.AuthTypeOIDC,
		OIDC: &model.OIDCConfig{
			Provider: "github",
			Issuer:   "https://token.actions.githubusercontent.com",
			Audience: "https://boveda.example.com",
			Claims: map[string][]string{
				"repository": {"cafecito-games/boveda"},
			},
		},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	rec = harness.doJSON(t, harness.adminHandler, http.MethodGet, "/v1/admin/identities", fixtureBootstrapAdminToken, nil)
	harness.capture(t, "listIdentities.ok", rec, http.StatusOK)

	// --- Workload auth operations ---
	// Unauthenticated whoami -> 401 unauthorized
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/auth/whoami", "", nil)
	harness.capture(t, "error.unauthorized", rec, http.StatusUnauthorized)

	rec = harness.doJSON(t, harness.workloadHandler, http.MethodPost, "/v1/auth/universal/login", "", model.LoginUniversalRequest{
		ClientID:     createdSecret.ClientID,
		ClientSecret: createdSecret.ClientSecret,
	})
	harness.capture(t, "universalLogin.ok", rec, http.StatusOK)

	var tokenResponse model.TokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tokenResponse))

	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/auth/whoami", tokenResponse.AccessToken, nil)
	harness.capture(t, "whoami.ok", rec, http.StatusOK)

	rec = harness.doJSON(t, harness.workloadHandler, http.MethodPost, "/v1/auth/token/renew", tokenResponse.AccessToken, nil)
	harness.capture(t, "renewToken.ok", rec, http.StatusOK)

	var renewedToken model.TokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &renewedToken))

	// OIDC login fixture (isolated vault with local mock OIDC issuer)
	captureOIDCLoginFixture(t, harness.captured)

	// --- Workload folder operations ---
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodPost, "/v1/projects/platform/envs/prod/folders", renewedToken.AccessToken, model.CreateFolderRequest{
		Path: "/services/auth",
	})
	harness.capture(t, "createFolder.ok", rec, http.StatusCreated)

	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/projects/platform/envs/prod/folders?path=/&recursive=true", renewedToken.AccessToken, nil)
	harness.capture(t, "listFolders.ok", rec, http.StatusOK)

	// Missing required path query -> 400 invalid_input
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodDelete, "/v1/projects/platform/envs/prod/folders", renewedToken.AccessToken, nil)
	harness.capture(t, "error.invalid_input", rec, http.StatusBadRequest)

	// Non-empty folder without recursive -> 409 folder_not_empty
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodDelete, "/v1/projects/platform/envs/prod/folders?path=/services&recursive=false", renewedToken.AccessToken, nil)
	harness.capture(t, "error.folder_not_empty", rec, http.StatusConflict)

	// --- Workload secret operations ---
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodPut, "/v1/projects/platform/envs/prod/secrets/db_password", renewedToken.AccessToken, model.PutSecretRequest{
		Path:          "/services/auth",
		Value:         "demo-secret-value-v1",
		ContentType:   "text/plain",
		Notes:         "initial fixture version",
		CreateFolders: true,
	})
	harness.capture(t, "putSecret.ok", rec, http.StatusOK)

	expectedVersion := 1
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodPut, "/v1/projects/platform/envs/prod/secrets/db_password", renewedToken.AccessToken, model.PutSecretRequest{
		Path:            "/services/auth",
		Value:           "demo-secret-value-v2",
		ContentType:     "text/plain",
		Notes:           "rotated fixture version",
		ExpectedVersion: &expectedVersion,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Stale expected_version -> 409 version_conflict
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodPut, "/v1/projects/platform/envs/prod/secrets/db_password", renewedToken.AccessToken, model.PutSecretRequest{
		Path:            "/services/auth",
		Value:           "stale-secret-value",
		ExpectedVersion: &expectedVersion,
	})
	harness.capture(t, "error.version_conflict", rec, http.StatusConflict)

	// Missing secret -> 404 not_found
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/projects/platform/envs/prod/secrets/missing_secret?path=/services/auth", renewedToken.AccessToken, nil)
	harness.capture(t, "error.not_found", rec, http.StatusNotFound)

	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/projects/platform/envs/prod/secrets/db_password?path=/services/auth", renewedToken.AccessToken, nil)
	harness.capture(t, "getSecret.ok", rec, http.StatusOK)

	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/projects/platform/envs/prod/secrets?path=/&recursive=true&include_values=true", renewedToken.AccessToken, nil)
	harness.capture(t, "listSecrets.ok", rec, http.StatusOK)

	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/projects/platform/envs/prod/secrets/db_password/versions?path=/services/auth&include_values=true", renewedToken.AccessToken, nil)
	harness.capture(t, "listSecretVersions.ok", rec, http.StatusOK)

	rec = harness.doJSON(t, harness.workloadHandler, http.MethodPost, "/v1/projects/platform/envs/prod/secrets/db_password/rollback", renewedToken.AccessToken, model.RollbackSecretRequest{
		Path:          "/services/auth",
		TargetVersion: 1,
		Notes:         "rollback to v1",
	})
	harness.capture(t, "rollbackSecret.ok", rec, http.StatusOK)

	// --- Admin policy, OIDC simulate, audit, status, backup/restore, rekey ---
	rec = harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/policies/check", fixtureBootstrapAdminToken, model.PolicyCheckRequest{
		IdentityID:  "worker-demo",
		Action:      model.ActionRead,
		Project:     "platform",
		Environment: "prod",
		Path:        "/services/auth",
		Listener:    model.ListenerWorkload,
	})
	harness.capture(t, "checkPolicy.ok", rec, http.StatusOK)

	rec = harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/oidc/simulate", fixtureBootstrapAdminToken, model.OIDCSimulateRequest{
		IdentityID: "ci-oidc",
		Claims: map[string]any{
			"iss":        "https://token.actions.githubusercontent.com",
			"aud":        "https://boveda.example.com",
			"repository": "cafecito-games/boveda",
		},
	})
	harness.capture(t, "simulateOIDC.ok", rec, http.StatusOK)

	rec = harness.doJSON(t, harness.adminHandler, http.MethodGet, "/v1/admin/audit?project=platform&action=project.create&limit=1", fixtureBootstrapAdminToken, nil)
	harness.capture(t, "queryAudit.ok", rec, http.StatusOK)

	// Huma schema validation error (limit=0 violates minimum:1) -> 400 invalid_input
	rec = harness.doJSON(t, harness.adminHandler, http.MethodGet, "/v1/admin/audit?limit=0", fixtureBootstrapAdminToken, nil)
	harness.capture(t, "error.validation", rec, http.StatusBadRequest)

	// Policy-denied environment access -> 403 forbidden
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/projects/platform/envs/staging/secrets", renewedToken.AccessToken, nil)
	harness.capture(t, "error.forbidden", rec, http.StatusForbidden)

	rec = harness.doJSON(t, harness.adminHandler, http.MethodGet, "/v1/admin/status", fixtureBootstrapAdminToken, nil)
	harness.capture(t, "getAdminStatus.ok", rec, http.StatusOK)

	// Backup export (binary) -> restore (JSON)
	backupResp := harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/backup", fixtureBootstrapAdminToken, nil)
	require.Equal(t, http.StatusOK, backupResp.Code)
	backupBundle := backupResp.Body.Bytes()
	require.NotEmpty(t, backupBundle)

	restoreReq := httptest.NewRequest(http.MethodPost, "/v1/admin/restore", bytes.NewReader(backupBundle))
	restoreReq.Header.Set("Authorization", "Bearer "+fixtureBootstrapAdminToken)
	restoreRec := httptest.NewRecorder()
	harness.adminHandler.ServeHTTP(restoreRec, restoreReq)
	harness.capture(t, "restoreBackup.ok", restoreRec, http.StatusOK)

	// Restore exceeding MaxBytesReader -> 413 request_too_large
	largeBodyReq := httptest.NewRequest(http.MethodPost, "/v1/admin/restore", bytes.NewReader(bytes.Repeat([]byte("x"), 64)))
	largeBodyReq.Header.Set("Authorization", "Bearer "+fixtureBootstrapAdminToken)
	largeBodyRec := httptest.NewRecorder()
	largeBodyReq.Body = http.MaxBytesReader(largeBodyRec, largeBodyReq.Body, 16)
	harness.adminHandler.ServeHTTP(largeBodyRec, largeBodyReq)
	harness.capture(t, "error.request_too_large", largeBodyRec, http.StatusRequestEntityTooLarge)

	// Rekey vault
	rec = harness.doJSON(t, harness.adminHandler, http.MethodPost, "/v1/admin/rekey", fixtureBootstrapAdminToken, model.RekeyRequest{
		NewKEK:    strings.Repeat("cd", 32),
		NewKEKID:  "kek-v2",
		RewrapAll: true,
	})
	harness.capture(t, "rekeyVault.ok", rec, http.StatusOK)

	// Storage unavailable -> 503 unavailable
	harness.store.failPing = true
	rec = harness.doJSON(t, harness.workloadHandler, http.MethodGet, "/v1/readyz", "", nil)
	harness.capture(t, "error.unavailable", rec, http.StatusServiceUnavailable)

	// --- Persist or verify against committed api/testdata/fixtures/*.json ---
	fixturesDir := contractFixturesDir(t)

	if shouldUpdateFixtures() {
		require.NoError(t, os.MkdirAll(fixturesDir, 0o755))

		existingEntries, err := os.ReadDir(fixturesDir)
		require.NoError(t, err)
		for _, entry := range existingEntries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			baseName := strings.TrimSuffix(entry.Name(), ".json")
			if _, keep := harness.captured[baseName]; !keep {
				require.NoError(t, os.Remove(filepath.Join(fixturesDir, entry.Name())))
			}
		}

		for name, content := range harness.captured {
			targetPath := filepath.Join(fixturesDir, name+".json")
			require.NoError(t, os.WriteFile(targetPath, content, 0o644))
		}
		return
	}

	entries, err := os.ReadDir(fixturesDir)
	require.NoError(t, err, "committed fixtures directory missing (%s); run BOVEDA_UPDATE_FIXTURES=1 go test ./internal/api -run TestContractFixtures", fixturesDir)

	var onDisk []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		onDisk = append(onDisk, strings.TrimSuffix(entry.Name(), ".json"))
	}
	slices.Sort(onDisk)

	expectedNames := make([]string, 0, len(harness.captured))
	for name := range harness.captured {
		expectedNames = append(expectedNames, name)
	}
	slices.Sort(expectedNames)

	assert.Equal(t, expectedNames, onDisk, "committed fixture set in %s drifted from TestContractFixtures", fixturesDir)

	for _, name := range expectedNames {
		fixturePath := filepath.Join(fixturesDir, name+".json")
		diskBytes, readErr := os.ReadFile(fixturePath)
		require.NoError(t, readErr, "read fixture %s", fixturePath)
		require.True(t, json.Valid(diskBytes), "fixture %s is not valid JSON", fixturePath)
		assert.Equal(
			t,
			string(harness.captured[name]),
			string(diskBytes),
			"fixture %s drifted from live Huma handler output; run BOVEDA_UPDATE_FIXTURES=1 go test ./internal/api -run TestContractFixtures",
			name+".json",
		)
	}
}

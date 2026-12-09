// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/auth"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

const testBootstrapToken = "bootstrap-admin-test-token"

type testHarness struct {
	store          storage.Store
	kekHex         string
	vault          *vault.Vault
	server         *Server
	workloadServer *httptest.Server
	adminServer    *httptest.Server
}

func newTestHarness(t *testing.T, store storage.Store, kekHex string, oidcVerifier *auth.OIDCVerifier, mutateConfig func(*config.Config)) *testHarness {
	t.Helper()
	if store == nil {
		store = storage.NewMemoryStore("http-test")
	}
	if kekHex == "" {
		key, err := crypto.GenerateKey()
		require.NoError(t, err, "generate KEK")
		kekHex = hex.EncodeToString(key)
	}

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
		Config:       cfg,
		Store:        store,
		Version:      "v1.0.0-test",
		OIDCVerifier: oidcVerifier,
	})
	require.NoError(t, err, "vault.Open")

	srv, err := New(vaultEngine, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		_ = vaultEngine.Close(context.Background())
		require.NoError(t, err, "server.New")
	}

	workloadHTTP := httptest.NewServer(srv.WorkloadHandler())
	adminHTTP := httptest.NewServer(srv.AdminHandler())

	t.Cleanup(func() {
		workloadHTTP.Close()
		adminHTTP.Close()
		assert.NoError(t, vaultEngine.Close(context.Background()), "vault.Close")
	})

	return &testHarness{
		store:          store,
		kekHex:         kekHex,
		vault:          vaultEngine,
		server:         srv,
		workloadServer: workloadHTTP,
		adminServer:    adminHTTP,
	}
}

func doJSONRequest(t *testing.T, client *http.Client, method, targetURL, bearerToken string, body any) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(t, err, "marshal request body")
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(context.Background(), method, targetURL, reader)
	require.NoError(t, err, "NewRequest %s %s", method, targetURL)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		request.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	response, err := client.Do(request)
	require.NoError(t, err, "HTTP %s %s failed", method, targetURL)
	defer func() { _ = response.Body.Close() }()
	responseBody, err := io.ReadAll(response.Body)
	require.NoError(t, err, "read response body")
	return response, responseBody
}

func decodeResponse[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var value T
	require.NoError(t, json.Unmarshal(raw, &value), "unmarshal response %q", string(raw))
	return value
}

func TestSplitListenerIsolationAndSecurityHeaders(t *testing.T) {
	t.Parallel()

	harness := newTestHarness(t, nil, "", nil, nil)
	client := harness.workloadServer.Client()

	// Health & readiness probes work on both listeners with security headers
	for _, entry := range []struct {
		url      string
		listener model.ListenerKind
	}{
		{harness.workloadServer.URL + "/v1/healthz", model.ListenerWorkload},
		{harness.adminServer.URL + "/v1/healthz", model.ListenerAdmin},
	} {
		resp, body := doJSONRequest(t, client, http.MethodGet, entry.url, "", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, "GET %s", entry.url)
		assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
		assert.Equal(t, "DENY", resp.Header.Get("X-Frame-Options"))
		assert.NotEmpty(t, resp.Header.Get("X-Request-Id"), "expected non-empty X-Request-Id header")
		health := decodeResponse[model.HealthResponse](t, body)
		assert.Equal(t, "ok", health.Status)
		assert.Equal(t, entry.listener, health.Listener)
	}

	// Admin routes MUST return 404 on workload listener
	adminPaths := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/admin/status"},
		{http.MethodGet, "/v1/admin/projects"},
		{http.MethodGet, "/v1/admin/identities"},
		{http.MethodGet, "/v1/admin/audit"},
		{http.MethodPost, "/v1/admin/rekey"},
		{http.MethodPost, "/v1/admin/backup"},
	}
	for _, route := range adminPaths {
		resp, _ := doJSONRequest(t, client, route.method, harness.workloadServer.URL+route.path, testBootstrapToken, nil)
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "workload %s %s", route.method, route.path)
	}

	// Same admin route returns 200 on admin listener with bootstrap admin token
	resp, body := doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/admin/status", testBootstrapToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "admin GET /v1/admin/status: %s", string(body))
	status := decodeResponse[model.VaultStatusResponse](t, body)
	assert.Equal(t, "kek-v1", status.ActiveKEKID)
	assert.Equal(t, "memory", status.StorageDriver)

	// Bootstrap admin token is rejected on workload listener even for workload routes
	resp, _ = doJSONRequest(t, client, http.MethodGet, harness.workloadServer.URL+"/v1/auth/whoami", testBootstrapToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "bootstrap token on workload listener")
}

func TestHTTPNetworkScopePolicyAndExactSecretLifecycle(t *testing.T) {
	t.Parallel()

	harness := newTestHarness(t, nil, "", nil, nil)
	client := harness.adminServer.Client()

	// Create project + env via Admin API
	resp, body := doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/projects", testBootstrapToken, model.CreateProjectRequest{
		Slug:         "uzirctl",
		DisplayName:  "Uzirctl",
		Environments: []string{"prod"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create project: %s", string(body))

	// Seed secrets including trailing spaces/newlines, PEM block, and raw binary
	pemValue := "-----BEGIN RSA PRIVATE KEY-----\nLINE1\nLINE2\n-----END RSA PRIVATE KEY-----\n"
	spacedValue := "  hello world   \n"
	binaryValue := []byte{0x00, 0xde, 0xad, 0xbe, 0xef, 0xff, 0x0a}

	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ghcr_token", testBootstrapToken, model.PutSecretRequest{
		Path:          "/deploy",
		Value:         spacedValue,
		CreateFolders: true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "put ghcr_token: %s", string(body))

	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/raw_key", testBootstrapToken, model.PutSecretRequest{
		Path:          "/deploy",
		Value:         base64.StdEncoding.EncodeToString(binaryValue),
		Encoding:      model.EncodingBase64,
		CreateFolders: true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "put raw_key: %s", string(body))

	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/editor_pem", testBootstrapToken, model.PutSecretRequest{
		Path:          "/uziredit",
		Value:         pemValue,
		CreateFolders: true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "put editor_pem: %s", string(body))

	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ios_cert", testBootstrapToken, model.PutSecretRequest{
		Path:          "/client/ios",
		Value:         "ios-secret",
		CreateFolders: true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "put ios_cert: %s", string(body))

	// Update ghcr_token with wrong expected_version -> 409 Conflict
	wrongVersion := 5
	resp, _ = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ghcr_token", testBootstrapToken, model.PutSecretRequest{
		Path:            "/deploy",
		Value:           "v2-value",
		ExpectedVersion: &wrongVersion,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, "expected 409 Conflict on expected_version mismatch")

	// Update ghcr_token with expected_version=1 -> v2, then rollback to v1 -> v3
	expectedV1 := 1
	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ghcr_token", testBootstrapToken, model.PutSecretRequest{
		Path:            "/deploy",
		Value:           "v2-value",
		ExpectedVersion: &expectedV1,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "put v2: %s", string(body))

	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ghcr_token/rollback", testBootstrapToken, model.RollbackSecretRequest{
		Path:          "/deploy",
		TargetVersion: 1,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "rollback: %s", string(body))
	rolledItem := decodeResponse[model.SecretItem](t, body)
	assert.Equal(t, 3, rolledItem.Version)

	// Create private_only identity + uzir-ci (any) identity
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities", testBootstrapToken, model.CreateIdentityRequest{
		ID:           "private-agent",
		Name:         "Private Agent",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopePrivateOnly,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create private-agent: %s", string(body))

	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities/private-agent/secrets", testBootstrapToken, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create private-agent secret: %s", string(body))
	privateCreds := decodeResponse[model.CreateClientSecretResponse](t, body)

	// private_only rejected on workload listener (403) even with valid credentials
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.workloadServer.URL+"/v1/auth/universal/login", "", model.LoginUniversalRequest{
		ClientID:     privateCreds.ClientID,
		ClientSecret: privateCreds.ClientSecret,
	})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "private_only login on workload listener")

	// private_only succeeds on admin listener (200)
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/auth/universal/login", "", model.LoginUniversalRequest{
		ClientID:     privateCreds.ClientID,
		ClientSecret: privateCreds.ClientSecret,
	})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "private_only login on admin listener")

	// Create uzir-ci identity with network_scope=any and allow/deny policy
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities", testBootstrapToken, model.CreateIdentityRequest{
		ID:           "uzir-ci",
		Name:         "Uzir CI",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead, model.ActionList},
			},
			{
				Effect:       model.PolicyEffectDeny,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/uziredit/**", "/client/**"},
				Actions:      []model.Action{model.ActionAll},
			},
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create uzir-ci: %s", string(body))

	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities/uzir-ci/secrets", testBootstrapToken, model.CreateClientSecretRequest{Description: "ci-key"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create uzir-ci secret: %s", string(body))
	ciCreds := decodeResponse[model.CreateClientSecretResponse](t, body)

	// uzir-ci logs in on workload listener
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.workloadServer.URL+"/v1/auth/universal/login", "", model.LoginUniversalRequest{
		ClientID:     ciCreds.ClientID,
		ClientSecret: ciCreds.ClientSecret,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "uzir-ci login: %s", string(body))
	ciToken := decodeResponse[model.TokenResponse](t, body)

	// ListSecrets recursive returns only /deploy secrets (filtering out /uziredit and /client)
	resp, body = doJSONRequest(t, client, http.MethodGet, harness.workloadServer.URL+"/v1/projects/uzirctl/envs/prod/secrets?path=/&recursive=true&include_values=true", ciToken.AccessToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "uzir-ci list secrets: %s", string(body))
	listed := decodeResponse[model.ListSecretsResponse](t, body)
	require.Len(t, listed.Secrets, 2)
	for _, secret := range listed.Secrets {
		assert.Equal(t, "/deploy", secret.Path, "unexpected secret path leaked past deny rule")
		if secret.Name == "ghcr_token" {
			assert.Equal(t, spacedValue, secret.Value, "ghcr_token exact bytes mismatch after rollback")
		}
		if secret.Name == "raw_key" {
			decoded, err := model.DecodeSecretBytes(secret.Value, secret.Encoding)
			require.NoError(t, err, "raw_key DecodeSecretBytes")
			assert.Equal(t, binaryValue, decoded, "raw_key binary fidelity failed")
		}
	}

	// Direct GET on denied secret returns 403
	resp, _ = doJSONRequest(t, client, http.MethodGet, harness.workloadServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/editor_pem?path=/uziredit", ciToken.AccessToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "uzir-ci GET /uziredit/editor_pem")

	// Admin dry-run policy check confirms deny rule
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/policies/check", testBootstrapToken, model.PolicyCheckRequest{
		IdentityID:  "uzir-ci",
		Action:      model.ActionRead,
		Project:     "uzirctl",
		Environment: "prod",
		Path:        "/client/ios/ios_cert",
		Listener:    model.ListenerWorkload,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "policy check: %s", string(body))
	checkResp := decodeResponse[model.PolicyCheckResponse](t, body)
	assert.False(t, checkResp.Allowed, "expected explicit deny from policy check")
	assert.NotNil(t, checkResp.DeniedByRule, "expected explicit deny rule from policy check")
}

func TestHTTPOIDCLoginAuditAndSimulate(t *testing.T) {
	t.Parallel()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err, "generate Ed25519 keypair")

	var jwksServer *httptest.Server
	jwksServer = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(writer).Encode(map[string]string{
				"issuer":   jwksServer.URL,
				"jwks_uri": jwksServer.URL + "/.well-known/jwks",
			})
		case "/.well-known/jwks":
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"keys": []map[string]string{
					{
						"kty": "OKP",
						"crv": "Ed25519",
						"use": "sig",
						"alg": "EdDSA",
						"kid": "gh-kid-1",
						"x":   base64.RawURLEncoding.EncodeToString(publicKey),
					},
				},
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer jwksServer.Close()

	signJWT := func(claims map[string]any) string {
		headerBytes, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "gh-kid-1", "typ": "JWT"})
		payloadBytes, _ := json.Marshal(claims)
		signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
		signature := ed25519.Sign(privateKey, []byte(signingInput))
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	}

	harness := newTestHarness(t, nil, "", auth.NewOIDCVerifier(jwksServer.Client(), auth.OIDCEndpointPolicy{AllowInsecureHTTP: true}), nil)
	client := harness.workloadServer.Client()

	resp, body := doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities", testBootstrapToken, model.CreateIdentityRequest{
		ID:       "gh-actions",
		Name:     "GitHub Actions CI",
		AuthType: model.AuthTypeOIDC,
		OIDC: &model.OIDCConfig{
			Provider: "github",
			Issuer:   jwksServer.URL,
			Claims: map[string][]string{
				"repository": {"cafecito-games/uzir"},
			},
		},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create OIDC identity: %s", string(body))

	nowUnix := time.Now().UTC().Unix()
	goodJWT := signJWT(map[string]any{
		"iss":        jwksServer.URL,
		"aud":        "https://boveda.example.com",
		"sub":        "repo:cafecito-games/uzir:ref:refs/heads/main",
		"repository": "cafecito-games/uzir",
		"iat":        nowUnix - 5,
		"exp":        nowUnix + 300,
	})
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.workloadServer.URL+"/v1/auth/oidc/login", "", model.LoginOIDCRequest{
		IdentityID: "gh-actions",
		JWT:        goodJWT,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "OIDC login good JWT: %s", string(body))
	tokenResp := decodeResponse[model.TokenResponse](t, body)

	// Verify whoami works with minted OIDC session token
	resp, body = doJSONRequest(t, client, http.MethodGet, harness.workloadServer.URL+"/v1/auth/whoami", tokenResp.AccessToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "whoami: %s", string(body))
	whoami := decodeResponse[model.WhoAmIResponse](t, body)
	assert.Equal(t, "gh-actions", whoami.IdentityID)
	assert.Equal(t, "oidc", whoami.AuthMethod)

	// Bad repository JWT returns opaque 401 to caller, detailed mismatch in /v1/admin/audit
	badJWT := signJWT(map[string]any{
		"iss":        jwksServer.URL,
		"aud":        "https://boveda.example.com",
		"sub":        "repo:untrusted/repo:ref:refs/heads/main",
		"repository": "untrusted/repo",
		"iat":        nowUnix - 5,
		"exp":        nowUnix + 300,
	})
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.workloadServer.URL+"/v1/auth/oidc/login", "", model.LoginOIDCRequest{
		IdentityID: "gh-actions",
		JWT:        badJWT,
	})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "OIDC login bad JWT")
	assert.NotContains(t, string(body), "untrusted/repo", "OIDC HTTP error leaked internal claim mismatch")
	assert.NotContains(t, string(body), "cafecito-games/uzir", "OIDC HTTP error leaked internal claim mismatch")

	resp, body = doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/admin/audit?action=auth.oidc.login&outcome=denied", testBootstrapToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET /v1/admin/audit: %s", string(body))
	auditResp := decodeResponse[model.ListAuditResponse](t, body)
	require.NotEmpty(t, auditResp.Events, "expected actionable mismatch detail in /v1/admin/audit")
	assert.Contains(t, auditResp.Events[0].Detail, "untrusted/repo")

	// Admin OIDC simulate endpoint
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/oidc/simulate", testBootstrapToken, model.OIDCSimulateRequest{
		IdentityID: "gh-actions",
		JWT:        badJWT,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "POST /v1/admin/oidc/simulate: %s", string(body))
	simResp := decodeResponse[model.OIDCSimulateResponse](t, body)
	assert.False(t, simResp.Allowed)
	assert.NotEmpty(t, simResp.Checks)
}

func TestHTTPRestartTokenRenewalRevocationRekeyAndBackupRestore(t *testing.T) {
	t.Parallel()

	sharedStore := storage.NewMemoryStore("restart-http")
	key1, err := crypto.GenerateKey()
	require.NoError(t, err, "generate KEK 1")
	kek1Hex := hex.EncodeToString(key1)
	key2, err := crypto.GenerateKey()
	require.NoError(t, err, "generate KEK 2")
	kek2Hex := hex.EncodeToString(key2)

	harness1 := newTestHarness(t, sharedStore, kek1Hex, nil, nil)
	client := harness1.adminServer.Client()

	doJSONRequest(t, client, http.MethodPost, harness1.adminServer.URL+"/v1/admin/projects", testBootstrapToken, model.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	doJSONRequest(t, client, http.MethodPut, harness1.adminServer.URL+"/v1/projects/app/envs/prod/secrets/token", testBootstrapToken, model.PutSecretRequest{
		Path:  "/",
		Value: "persisted-secret-value",
	})
	doJSONRequest(t, client, http.MethodPost, harness1.adminServer.URL+"/v1/admin/identities", testBootstrapToken, model.CreateIdentityRequest{
		ID:           "svc-app",
		Name:         "Service App",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"app"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead, model.ActionList},
			},
		},
	})
	_, secretBody := doJSONRequest(t, client, http.MethodPost, harness1.adminServer.URL+"/v1/admin/identities/svc-app/secrets", testBootstrapToken, nil)
	creds := decodeResponse[model.CreateClientSecretResponse](t, secretBody)

	_, loginBody := doJSONRequest(t, client, http.MethodPost, harness1.workloadServer.URL+"/v1/auth/universal/login", "", model.LoginUniversalRequest{
		ClientID:     creds.ClientID,
		ClientSecret: creds.ClientSecret,
	})
	session := decodeResponse[model.TokenResponse](t, loginBody)

	// Export backup via HTTP
	backupResp, backupBytes := doJSONRequest(t, client, http.MethodPost, harness1.adminServer.URL+"/v1/admin/backup", testBootstrapToken, nil)
	require.Equal(t, http.StatusOK, backupResp.StatusCode, "POST /v1/admin/backup")
	require.NotEmpty(t, backupBytes, "expected non-empty backup bundle")

	// Restart server over the same sharedStore + KEK
	harness2 := newTestHarness(t, sharedStore, kek1Hex, nil, nil)

	// Pre-restart token MUST survive restart and fetch secret
	resp, body := doJSONRequest(t, client, http.MethodGet, harness2.workloadServer.URL+"/v1/projects/app/envs/prod/secrets/token?path=/", session.AccessToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET secret with pre-restart token: %s", string(body))
	fetched := decodeResponse[model.SecretItem](t, body)
	assert.Equal(t, "persisted-secret-value", fetched.Value)

	// Renew token
	resp, body = doJSONRequest(t, client, http.MethodPost, harness2.workloadServer.URL+"/v1/auth/token/renew", session.AccessToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "renew token: %s", string(body))
	renewed := decodeResponse[model.TokenResponse](t, body)

	// Revoke original token -> must be rejected while renewed token still works
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness2.workloadServer.URL+"/v1/auth/token/revoke", session.AccessToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "revoke token")
	resp, _ = doJSONRequest(t, client, http.MethodGet, harness2.workloadServer.URL+"/v1/auth/whoami", session.AccessToken, nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "revoked token whoami")
	resp, _ = doJSONRequest(t, client, http.MethodGet, harness2.workloadServer.URL+"/v1/auth/whoami", renewed.AccessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "renewed token whoami")

	// Delete secret, then restore backup via HTTP POST /v1/admin/restore
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness2.adminServer.URL+"/v1/projects/app/envs/prod/secrets/token?path=/", testBootstrapToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "delete secret")
	restoreReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, harness2.adminServer.URL+"/v1/admin/restore", bytes.NewReader(backupBytes))
	require.NoError(t, err, "build restore request")
	restoreReq.Header.Set("Authorization", "Bearer "+testBootstrapToken)
	restoreResp, err := client.Do(restoreReq)
	require.NoError(t, err, "POST /v1/admin/restore failed")
	_ = restoreResp.Body.Close()
	require.Equal(t, http.StatusOK, restoreResp.StatusCode, "POST /v1/admin/restore")

	// Secret is back after restore!
	resp, body = doJSONRequest(t, client, http.MethodGet, harness2.adminServer.URL+"/v1/projects/app/envs/prod/secrets/token?path=/", testBootstrapToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET restored secret: %s", string(body))
	assert.Equal(t, "persisted-secret-value", decodeResponse[model.SecretItem](t, body).Value)

	// Rekey with rewrap_all=true via HTTP
	resp, body = doJSONRequest(t, client, http.MethodPost, harness2.adminServer.URL+"/v1/admin/rekey", testBootstrapToken, model.RekeyRequest{
		NewKEK:    kek2Hex,
		NewKEKID:  "kek-v2",
		RewrapAll: true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "POST /v1/admin/rekey: %s", string(body))
	rekeyResp := decodeResponse[model.RekeyResponse](t, body)
	assert.Equal(t, "kek-v2", rekeyResp.ActiveKEKID)
	assert.GreaterOrEqual(t, rekeyResp.RewrappedCount, 3)

	// Restart with new KEK decrypts everything cleanly
	harness3 := newTestHarness(t, sharedStore, kek2Hex, nil, nil)
	resp, body = doJSONRequest(t, client, http.MethodGet, harness3.adminServer.URL+"/v1/projects/app/envs/prod/secrets/token?path=/", testBootstrapToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET secret after rekey restart: %s", string(body))
	assert.Equal(t, "persisted-secret-value", decodeResponse[model.SecretItem](t, body).Value)
}

func TestAuthenticationRoutesRateLimitedOnBothListeners(t *testing.T) {
	t.Parallel()

	harness := newTestHarness(t, nil, "", nil, func(cfg *config.Config) {
		cfg.Server.RateLimitPerMin = 1000
		cfg.Server.AuthRateLimitPerMin = 2
	})

	for _, listener := range []struct {
		name    string
		baseURL string
	}{
		{name: "workload", baseURL: harness.workloadServer.URL},
		{name: "admin", baseURL: harness.adminServer.URL},
	} {
		t.Run(listener.name, func(t *testing.T) {
			client := harness.workloadServer.Client()
			limited := false
			for attempt := 1; attempt <= 6; attempt++ {
				response, _ := doJSONRequest(t, client, http.MethodPost, listener.baseURL+"/v1/auth/universal/login", "", model.LoginUniversalRequest{
					ClientID:     "bvd_cid_missing",
					ClientSecret: "bvd_sec_wrong",
				})
				if response.StatusCode == http.StatusTooManyRequests {
					limited = true
					break
				}
			}
			assert.True(t, limited, "repeated invalid Universal Auth attempts must be rate limited on the %s listener", listener.name)
		})
	}
}

func TestNonAuthenticationRoutesRateLimitedOnAdminListener(t *testing.T) {
	t.Parallel()

	// The admin listener has its own budget, higher than the workload one so that a
	// single operator client can drive an import or export without being throttled.
	harness := newTestHarness(t, nil, "", nil, func(cfg *config.Config) {
		cfg.Server.AdminRateLimitPerMin = 3
	})
	client := harness.adminServer.Client()

	limited := false
	for attempt := 1; attempt <= 8; attempt++ {
		response, _ := doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/admin/status", testBootstrapToken, nil)
		if response.StatusCode == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	assert.True(t, limited, "the admin listener must enforce the general per-source rate limit")
}

func TestTailscaleProxyHeadersRejectedFromUntrustedPeer(t *testing.T) {
	t.Parallel()

	// Header mode is enabled, but the local test client is not one of the configured
	// Tailscale Serve proxies, so a direct request carrying an allowed login must not
	// be granted an admin identity.
	harness := newTestHarness(t, nil, "", nil, func(cfg *config.Config) {
		cfg.Auth.TailscaleWhoIs = config.TailscaleWhoIsConfig{
			Enabled:           true,
			TrustProxyHeaders: true,
			TrustedProxyCIDRs: []string{"100.64.0.1/32"},
			AllowedLogins:     []string{"operator@example.com"},
		}
	})
	client := harness.adminServer.Client()

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.adminServer.URL+"/v1/admin/status", nil)
	require.NoError(t, err)
	request.Header.Set("Tailscale-User-Login", "operator@example.com")
	request.Header.Set("Tailscale-User-Name", "Operator")

	response, err := client.Do(request)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	assert.Contains(t,
		[]int{http.StatusUnauthorized, http.StatusForbidden},
		response.StatusCode,
		"spoofed Tailscale identity headers from a direct caller must be rejected",
	)
}

func TestRateLimitingTrustedProxyCIDRsTailscaleAndMaxBody(t *testing.T) {
	t.Parallel()

	harness := newTestHarness(t, nil, "", nil, func(cfg *config.Config) {
		cfg.Server.RateLimitPerMin = 3
		cfg.Server.MaxBodyBytes = 256
		cfg.Server.TrustedProxies = []string{"127.0.0.1/32", "::1/128"}
		cfg.Auth.TailscaleWhoIs = config.TailscaleWhoIsConfig{
			Enabled:           true,
			TrustProxyHeaders: true,
			TrustedProxyCIDRs: []string{"127.0.0.1/32", "::1/128"},
			AllowedLogins:     []string{"operator@example.com"},
		}
	})
	client := harness.workloadServer.Client()

	// Tailscale WhoIs header works on Admin listener for allowed login
	tsReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.adminServer.URL+"/v1/admin/status", nil)
	require.NoError(t, err)
	tsReq.Header.Set("Tailscale-User-Login", "operator@example.com")
	tsReq.Header.Set("Tailscale-User-Name", "Operator")
	tsResp, err := client.Do(tsReq)
	require.NoError(t, err, "Tailscale admin request failed")
	_ = tsResp.Body.Close()
	assert.Equal(t, http.StatusOK, tsResp.StatusCode, "Tailscale allowed login on admin listener")

	// Unlisted Tailscale login returns 403
	tsDeniedReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.adminServer.URL+"/v1/admin/status", nil)
	require.NoError(t, err)
	tsDeniedReq.Header.Set("Tailscale-User-Login", "stranger@example.com")
	tsDeniedResp, err := client.Do(tsDeniedReq)
	require.NoError(t, err, "Tailscale denied request failed")
	_ = tsDeniedResp.Body.Close()
	assert.Equal(t, http.StatusForbidden, tsDeniedResp.StatusCode, "Tailscale unlisted login")

	// MaxBodyBytes enforces 413 Request Entity Too Large
	oversized := strings.Repeat("a", 512)
	resp, _ := doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/projects", testBootstrapToken, model.CreateProjectRequest{
		Slug:        "big",
		Description: oversized,
	})
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, "oversized body")

	// Trusted proxy X-Forwarded-For extraction and per-IP rate limiting on workload listener
	for attempt := 1; attempt <= 4; attempt++ {
		req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.workloadServer.URL+"/v1/auth/whoami", nil)
		require.NoError(t, reqErr)
		req.Header.Set("X-Forwarded-For", "198.51.100.77")
		rlResp, doErr := client.Do(req)
		require.NoError(t, doErr, "rate limit request %d failed", attempt)
		_ = rlResp.Body.Close()
		if attempt <= 3 {
			require.NotEqual(t, http.StatusTooManyRequests, rlResp.StatusCode, "request %d unexpectedly rate limited", attempt)
		}
		if attempt == 4 {
			require.Equal(t, http.StatusTooManyRequests, rlResp.StatusCode, "4th request from same IP")
			assert.NotEmpty(t, rlResp.Header.Get("Retry-After"), "expected Retry-After header on 429 response")
		}
	}

	// Different client IP via trusted proxy still gets its own rate limit bucket
	otherIPReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.workloadServer.URL+"/v1/auth/whoami", nil)
	require.NoError(t, err)
	otherIPReq.Header.Set("X-Forwarded-For", "203.0.113.99")
	otherIPResp, err := client.Do(otherIPReq)
	require.NoError(t, err, "other IP request failed")
	_ = otherIPResp.Body.Close()
	assert.NotEqual(t, http.StatusTooManyRequests, otherIPResp.StatusCode, "distinct client IP should not share rate limit bucket")

	// Health probe is exempt from rate limit even from exhausted IP
	healthReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.workloadServer.URL+"/v1/healthz", nil)
	require.NoError(t, err)
	healthReq.Header.Set("X-Forwarded-For", "198.51.100.77")
	healthResp, err := client.Do(healthReq)
	require.NoError(t, err, "healthz request failed")
	_ = healthResp.Body.Close()
	assert.Equal(t, http.StatusOK, healthResp.StatusCode, "healthz should not be rate limited")
}

func TestUntrustedProxyIgnoresSpoofedXFF(t *testing.T) {
	t.Parallel()

	request := httptest.NewRequest(http.MethodGet, "/v1/auth/whoami", nil)
	request.RemoteAddr = "198.51.100.55:44321"
	request.Header.Set("X-Forwarded-For", "10.0.0.1")
	request.Header.Set("X-Real-IP", "10.0.0.2")

	trusted, err := parseTrustedProxies([]string{"127.0.0.1/32"})
	require.NoError(t, err, "parseTrustedProxies")
	assert.Equal(t, "198.51.100.55", extractClientIP(request, trusted), "extractClientIP honored spoofed headers from untrusted peer")

	// Trusted proxy walks right-to-left skipping trusted hops
	proxied := httptest.NewRequest(http.MethodGet, "/v1/auth/whoami", nil)
	proxied.RemoteAddr = "127.0.0.1:54321"
	proxied.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.8, 127.0.0.1")
	assert.Equal(t, "203.0.113.8", extractClientIP(proxied, trusted))
}

func TestPanicRecoveryAndStartShutdownLifecycle(t *testing.T) {
	t.Parallel()

	// Panic recovery never leaks panic details
	panicking := recoveryMiddleware(slog.New(slog.NewTextHandler(io.Discard, nil)), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("super-secret-value-must-not-leak")
	}))
	recorder := httptest.NewRecorder()
	panicking.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/test", nil))
	assert.Equal(t, http.StatusInternalServerError, recorder.Code, "panic recovery status")
	assert.NotContains(t, recorder.Body.String(), "super-secret-value", "panic recovery leaked panic payload")

	// Real TCP Start + graceful Shutdown on ephemeral ports
	key, err := crypto.GenerateKey()
	require.NoError(t, err, "generate KEK")
	cfg := config.Config{
		Server: config.ServerConfig{
			WorkloadListen:  "127.0.0.1:0",
			AdminListen:     "127.0.0.1:0",
			ShutdownTimeout: 5 * time.Second,
		},
		Storage: config.StorageConfig{
			Driver: "memory",
			KEK:    hex.EncodeToString(key),
		},
		Auth: config.AuthConfig{
			BootstrapAdminToken: testBootstrapToken,
		},
	}

	vaultEngine, err := vault.Open(context.Background(), vault.Options{
		Config: cfg,
		Store:  storage.NewMemoryStore("lifecycle"),
	})
	require.NoError(t, err, "vault.Open")
	defer func() { _ = vaultEngine.Close(context.Background()) }()

	srv, err := New(vaultEngine, cfg, nil)
	require.NoError(t, err, "server.New")

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneChannel := make(chan error, 1)
	go func() {
		doneChannel <- srv.Start(runCtx)
	}()

	require.Eventually(t, func() bool {
		return srv.WorkloadAddr() != "" && srv.AdminAddr() != ""
	}, 3*time.Second, 10*time.Millisecond, "timed out waiting for listeners to bind")

	resp, err := http.Get("http://" + srv.WorkloadAddr() + "/v1/healthz")
	require.NoError(t, err, "GET bound workload healthz failed")
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "bound workload healthz")

	cancel()
	select {
	case startErr := <-doneChannel:
		require.NoError(t, startErr, "server.Start returned error on graceful shutdown")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for server.Start to shut down")
	}
}

func TestHTTPAdminCRUDAndAllowAdminOnWorkload(t *testing.T) {
	t.Parallel()

	harness := newTestHarness(t, nil, "", nil, func(cfg *config.Config) {
		cfg.Server.AllowAdminOnWorkload = true
	})
	client := harness.workloadServer.Client()

	// When AllowAdminOnWorkload=true, admin status works on workload listener too
	resp, _ := doJSONRequest(t, client, http.MethodGet, harness.workloadServer.URL+"/v1/admin/status", testBootstrapToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "AllowAdminOnWorkload GET /v1/admin/status")

	// Project CRUD + Environment CRUD + Folder CRUD + Secret Versions
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/projects", testBootstrapToken, model.CreateProjectRequest{
		Slug:        "platform",
		DisplayName: "Platform",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "POST /v1/admin/projects")

	newDisplayName := "Platform Core"
	resp, body := doJSONRequest(t, client, http.MethodPatch, harness.adminServer.URL+"/v1/admin/projects/platform", testBootstrapToken, model.UpdateProjectRequest{
		DisplayName: &newDisplayName,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "PATCH project: %s", string(body))
	assert.Equal(t, newDisplayName, decodeResponse[model.Project](t, body).DisplayName)

	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/projects/platform/envs", testBootstrapToken, model.CreateEnvironmentRequest{
		Slug: "staging",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "POST env")

	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/projects/platform/envs/staging/folders", testBootstrapToken, model.CreateFolderRequest{
		Path: "/services/auth",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "POST folder")

	resp, body = doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/projects/platform/envs/staging/folders?path=/&recursive=true", testBootstrapToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET folders: %s", string(body))
	folders := decodeResponse[model.ListFoldersResponse](t, body)
	assert.Len(t, folders.Folders, 3, "expected 3 folders (/, /services, /services/auth)")

	resp, _ = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/platform/envs/staging/secrets/jwt_key", testBootstrapToken, model.PutSecretRequest{
		Path:  "/services/auth",
		Value: "v1-key",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "PUT secret")

	resp, body = doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/projects/platform/envs/staging/secrets/jwt_key/versions?path=/services/auth&include_values=true", testBootstrapToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET secret versions: %s", string(body))
	versions := decodeResponse[model.ListSecretVersionsResponse](t, body)
	require.Len(t, versions.Versions, 1)
	assert.Equal(t, "v1-key", versions.Versions[0].Value)

	// Non-empty folder delete -> 409, recursive -> 204
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/projects/platform/envs/staging/folders?path=/services&recursive=false", testBootstrapToken, nil)
	assert.Equal(t, http.StatusConflict, resp.StatusCode, "non-empty DELETE folder")
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/projects/platform/envs/staging/folders?path=/services&recursive=true", testBootstrapToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "recursive DELETE folder")

	// Delete env + delete project
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/admin/projects/platform/envs/staging", testBootstrapToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "DELETE env")
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/admin/projects/platform", testBootstrapToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "DELETE project")

	// Identity CRUD + revoke-tokens + delete client secret
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities", testBootstrapToken, model.CreateIdentityRequest{
		ID:       "temp-id",
		Name:     "Temp Identity",
		AuthType: model.AuthTypeUniversal,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "POST identity")
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities/temp-id/secrets", testBootstrapToken, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "POST identity secret")
	createdSecret := decodeResponse[model.CreateClientSecretResponse](t, body)

	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/admin/identities/temp-id/secrets/"+createdSecret.SecretID, testBootstrapToken, nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode, "DELETE identity secret")
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities/temp-id/revoke-tokens", testBootstrapToken, nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode, "POST revoke-tokens")
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/admin/identities/temp-id", testBootstrapToken, nil)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode, "DELETE identity")
}

func TestAdminListenerBudgetIsIndependentOfTheWorkloadBudget(t *testing.T) {
	t.Parallel()

	// A tight workload budget must not throttle batch admin work, which a single
	// operator address drives at a much higher request rate.
	harness := newTestHarness(t, nil, "", nil, func(cfg *config.Config) {
		cfg.Server.RateLimitPerMin = 2
		cfg.Server.AdminRateLimitPerMin = 50
	})
	client := harness.adminServer.Client()

	for attempt := 1; attempt <= 12; attempt++ {
		response, _ := doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/admin/status", testBootstrapToken, nil)
		require.NotEqual(t, http.StatusTooManyRequests, response.StatusCode,
			"admin request %d was throttled by the workload budget", attempt)
	}
}

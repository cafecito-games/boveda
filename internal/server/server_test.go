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

	"github.com/cafecito-games/boveda/internal/auth"
	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/internal/crypto"
	"github.com/cafecito-games/boveda/internal/model"
	"github.com/cafecito-games/boveda/internal/storage"
	"github.com/cafecito-games/boveda/internal/vault"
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
		if err != nil {
			t.Fatalf("generate KEK: %v", err)
		}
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
	if err != nil {
		t.Fatalf("vault.Open: %v", err)
	}

	srv, err := New(vaultEngine, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		_ = vaultEngine.Close(context.Background())
		t.Fatalf("server.New: %v", err)
	}

	workloadHTTP := httptest.NewServer(srv.WorkloadHandler())
	adminHTTP := httptest.NewServer(srv.AdminHandler())

	t.Cleanup(func() {
		workloadHTTP.Close()
		adminHTTP.Close()
		if closeErr := vaultEngine.Close(context.Background()); closeErr != nil {
			t.Errorf("vault.Close: %v", closeErr)
		}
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
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(context.Background(), method, targetURL, reader)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, targetURL, err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		request.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("HTTP %s %s failed: %v", method, targetURL, err)
	}
	defer func() { _ = response.Body.Close() }()
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return response, responseBody
}

func decodeResponse[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("unmarshal response %q: %v", string(raw), err)
	}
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
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", entry.url, resp.StatusCode)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", got)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
		}
		if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("X-Frame-Options = %q, want DENY", got)
		}
		if got := resp.Header.Get("X-Request-Id"); got == "" {
			t.Fatalf("expected non-empty X-Request-Id header")
		}
		health := decodeResponse[model.HealthResponse](t, body)
		if health.Status != "ok" || health.Listener != entry.listener {
			t.Fatalf("unexpected health response: %+v", health)
		}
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
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("workload %s %s returned %d, want 404", route.method, route.path, resp.StatusCode)
		}
	}

	// Same admin route returns 200 on admin listener with bootstrap admin token
	resp, body := doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/admin/status", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin GET /v1/admin/status = %d (%s), want 200", resp.StatusCode, string(body))
	}
	status := decodeResponse[model.VaultStatusResponse](t, body)
	if status.ActiveKEKID != "kek-v1" || status.StorageDriver != "memory" {
		t.Fatalf("unexpected admin status: %+v", status)
	}

	// Bootstrap admin token is rejected on workload listener even for workload routes
	resp, _ = doJSONRequest(t, client, http.MethodGet, harness.workloadServer.URL+"/v1/auth/whoami", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bootstrap token on workload listener returned %d, want 403", resp.StatusCode)
	}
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
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create project = %d (%s), want 201", resp.StatusCode, string(body))
	}

	// Seed secrets including trailing spaces/newlines, PEM block, and raw binary
	pemValue := "-----BEGIN RSA PRIVATE KEY-----\nLINE1\nLINE2\n-----END RSA PRIVATE KEY-----\n"
	spacedValue := "  hello world   \n"
	binaryValue := []byte{0x00, 0xde, 0xad, 0xbe, 0xef, 0xff, 0x0a}

	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ghcr_token", testBootstrapToken, model.PutSecretRequest{
		Path:          "/deploy",
		Value:         spacedValue,
		CreateFolders: true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put ghcr_token = %d (%s), want 200", resp.StatusCode, string(body))
	}
	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/raw_key", testBootstrapToken, model.PutSecretRequest{
		Path:          "/deploy",
		Value:         base64.StdEncoding.EncodeToString(binaryValue),
		Encoding:      model.EncodingBase64,
		CreateFolders: true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put raw_key = %d (%s), want 200", resp.StatusCode, string(body))
	}
	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/editor_pem", testBootstrapToken, model.PutSecretRequest{
		Path:          "/uziredit",
		Value:         pemValue,
		CreateFolders: true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put editor_pem = %d (%s), want 200", resp.StatusCode, string(body))
	}
	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ios_cert", testBootstrapToken, model.PutSecretRequest{
		Path:          "/client/ios",
		Value:         "ios-secret",
		CreateFolders: true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put ios_cert = %d (%s), want 200", resp.StatusCode, string(body))
	}

	// Update ghcr_token with wrong expected_version -> 409 Conflict
	wrongVersion := 5
	resp, _ = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ghcr_token", testBootstrapToken, model.PutSecretRequest{
		Path:            "/deploy",
		Value:           "v2-value",
		ExpectedVersion: &wrongVersion,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on expected_version mismatch, got %d", resp.StatusCode)
	}

	// Update ghcr_token with expected_version=1 -> v2, then rollback to v1 -> v3
	expectedV1 := 1
	resp, body = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ghcr_token", testBootstrapToken, model.PutSecretRequest{
		Path:            "/deploy",
		Value:           "v2-value",
		ExpectedVersion: &expectedV1,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put v2 = %d (%s), want 200", resp.StatusCode, string(body))
	}
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/ghcr_token/rollback", testBootstrapToken, model.RollbackSecretRequest{
		Path:          "/deploy",
		TargetVersion: 1,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rollback = %d (%s), want 200", resp.StatusCode, string(body))
	}
	rolledItem := decodeResponse[model.SecretItem](t, body)
	if rolledItem.Version != 3 {
		t.Fatalf("expected rollback version 3, got %d", rolledItem.Version)
	}

	// Create private_only identity + uzir-ci (any) identity
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities", testBootstrapToken, model.CreateIdentityRequest{
		ID:           "private-agent",
		Name:         "Private Agent",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopePrivateOnly,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create private-agent = %d (%s)", resp.StatusCode, string(body))
	}
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities/private-agent/secrets", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create private-agent secret = %d (%s)", resp.StatusCode, string(body))
	}
	privateCreds := decodeResponse[model.CreateClientSecretResponse](t, body)

	// private_only rejected on workload listener (403) even with valid credentials
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.workloadServer.URL+"/v1/auth/universal/login", "", model.LoginUniversalRequest{
		ClientID:     privateCreds.ClientID,
		ClientSecret: privateCreds.ClientSecret,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("private_only login on workload listener = %d, want 403", resp.StatusCode)
	}
	// private_only succeeds on admin listener (200)
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/auth/universal/login", "", model.LoginUniversalRequest{
		ClientID:     privateCreds.ClientID,
		ClientSecret: privateCreds.ClientSecret,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("private_only login on admin listener = %d, want 200", resp.StatusCode)
	}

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
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create uzir-ci = %d (%s)", resp.StatusCode, string(body))
	}
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities/uzir-ci/secrets", testBootstrapToken, model.CreateClientSecretRequest{Description: "ci-key"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create uzir-ci secret = %d (%s)", resp.StatusCode, string(body))
	}
	ciCreds := decodeResponse[model.CreateClientSecretResponse](t, body)

	// uzir-ci logs in on workload listener
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.workloadServer.URL+"/v1/auth/universal/login", "", model.LoginUniversalRequest{
		ClientID:     ciCreds.ClientID,
		ClientSecret: ciCreds.ClientSecret,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("uzir-ci login = %d (%s), want 200", resp.StatusCode, string(body))
	}
	ciToken := decodeResponse[model.TokenResponse](t, body)

	// ListSecrets recursive returns only /deploy secrets (filtering out /uziredit and /client)
	resp, body = doJSONRequest(t, client, http.MethodGet, harness.workloadServer.URL+"/v1/projects/uzirctl/envs/prod/secrets?path=/&recursive=true&include_values=true", ciToken.AccessToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("uzir-ci list secrets = %d (%s), want 200", resp.StatusCode, string(body))
	}
	listed := decodeResponse[model.ListSecretsResponse](t, body)
	if len(listed.Secrets) != 2 {
		t.Fatalf("expected 2 secrets under /deploy, got %d: %+v", len(listed.Secrets), listed.Secrets)
	}
	for _, secret := range listed.Secrets {
		if secret.Path != "/deploy" {
			t.Fatalf("unexpected secret path leaked past deny rule: %+v", secret)
		}
		if secret.Name == "ghcr_token" && secret.Value != spacedValue {
			t.Fatalf("ghcr_token exact bytes mismatch after rollback: got %q, want %q", secret.Value, spacedValue)
		}
		if secret.Name == "raw_key" {
			decoded, err := model.DecodeSecretBytes(secret.Value, secret.Encoding)
			if err != nil || !bytes.Equal(decoded, binaryValue) {
				t.Fatalf("raw_key binary fidelity failed: decoded=%x err=%v", decoded, err)
			}
		}
	}

	// Direct GET on denied secret returns 403
	resp, _ = doJSONRequest(t, client, http.MethodGet, harness.workloadServer.URL+"/v1/projects/uzirctl/envs/prod/secrets/editor_pem?path=/uziredit", ciToken.AccessToken, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("uzir-ci GET /uziredit/editor_pem = %d, want 403", resp.StatusCode)
	}

	// Admin dry-run policy check confirms deny rule
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/policies/check", testBootstrapToken, model.PolicyCheckRequest{
		IdentityID:  "uzir-ci",
		Action:      model.ActionRead,
		Project:     "uzirctl",
		Environment: "prod",
		Path:        "/client/ios/ios_cert",
		Listener:    model.ListenerWorkload,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("policy check = %d (%s)", resp.StatusCode, string(body))
	}
	checkResp := decodeResponse[model.PolicyCheckResponse](t, body)
	if checkResp.Allowed || checkResp.DeniedByRule == nil {
		t.Fatalf("expected explicit deny from policy check, got %+v", checkResp)
	}
}

func TestHTTPOIDCLoginAuditAndSimulate(t *testing.T) {
	t.Parallel()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 keypair: %v", err)
	}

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

	harness := newTestHarness(t, nil, "", auth.NewOIDCVerifier(jwksServer.Client()), nil)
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
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create OIDC identity = %d (%s)", resp.StatusCode, string(body))
	}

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
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("OIDC login good JWT = %d (%s), want 200", resp.StatusCode, string(body))
	}
	tokenResp := decodeResponse[model.TokenResponse](t, body)

	// Verify whoami works with minted OIDC session token
	resp, body = doJSONRequest(t, client, http.MethodGet, harness.workloadServer.URL+"/v1/auth/whoami", tokenResp.AccessToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("whoami = %d (%s)", resp.StatusCode, string(body))
	}
	whoami := decodeResponse[model.WhoAmIResponse](t, body)
	if whoami.IdentityID != "gh-actions" || whoami.AuthMethod != "oidc" {
		t.Fatalf("unexpected whoami: %+v", whoami)
	}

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
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("OIDC login bad JWT = %d, want 401", resp.StatusCode)
	}
	if strings.Contains(string(body), "untrusted/repo") || strings.Contains(string(body), "cafecito-games/uzir") {
		t.Fatalf("OIDC HTTP error leaked internal claim mismatch: %s", string(body))
	}

	resp, body = doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/admin/audit?action=auth.oidc.login&outcome=denied", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/admin/audit = %d (%s)", resp.StatusCode, string(body))
	}
	auditResp := decodeResponse[model.ListAuditResponse](t, body)
	if len(auditResp.Events) == 0 || !strings.Contains(auditResp.Events[0].Detail, "untrusted/repo") {
		t.Fatalf("expected actionable mismatch detail in /v1/admin/audit, got %+v", auditResp.Events)
	}

	// Admin OIDC simulate endpoint
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/oidc/simulate", testBootstrapToken, model.OIDCSimulateRequest{
		IdentityID: "gh-actions",
		JWT:        badJWT,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/admin/oidc/simulate = %d (%s)", resp.StatusCode, string(body))
	}
	simResp := decodeResponse[model.OIDCSimulateResponse](t, body)
	if simResp.Allowed || len(simResp.Checks) == 0 {
		t.Fatalf("expected simulate allowed=false with checks, got %+v", simResp)
	}
}

func TestHTTPRestartTokenRenewalRevocationRekeyAndBackupRestore(t *testing.T) {
	t.Parallel()

	sharedStore := storage.NewMemoryStore("restart-http")
	key1, _ := crypto.GenerateKey()
	kek1Hex := hex.EncodeToString(key1)
	key2, _ := crypto.GenerateKey()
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
	if backupResp.StatusCode != http.StatusOK || len(backupBytes) == 0 {
		t.Fatalf("POST /v1/admin/backup = %d len=%d", backupResp.StatusCode, len(backupBytes))
	}

	// Restart server over the same sharedStore + KEK
	harness2 := newTestHarness(t, sharedStore, kek1Hex, nil, nil)

	// Pre-restart token MUST survive restart and fetch secret
	resp, body := doJSONRequest(t, client, http.MethodGet, harness2.workloadServer.URL+"/v1/projects/app/envs/prod/secrets/token?path=/", session.AccessToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET secret with pre-restart token = %d (%s)", resp.StatusCode, string(body))
	}
	fetched := decodeResponse[model.SecretItem](t, body)
	if fetched.Value != "persisted-secret-value" {
		t.Fatalf("unexpected secret value: %q", fetched.Value)
	}

	// Renew token
	resp, body = doJSONRequest(t, client, http.MethodPost, harness2.workloadServer.URL+"/v1/auth/token/renew", session.AccessToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renew token = %d (%s)", resp.StatusCode, string(body))
	}
	renewed := decodeResponse[model.TokenResponse](t, body)

	// Revoke original token -> must be rejected while renewed token still works
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness2.workloadServer.URL+"/v1/auth/token/revoke", session.AccessToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke token = %d, want 204", resp.StatusCode)
	}
	resp, _ = doJSONRequest(t, client, http.MethodGet, harness2.workloadServer.URL+"/v1/auth/whoami", session.AccessToken, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token whoami = %d, want 401", resp.StatusCode)
	}
	resp, _ = doJSONRequest(t, client, http.MethodGet, harness2.workloadServer.URL+"/v1/auth/whoami", renewed.AccessToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renewed token whoami = %d, want 200", resp.StatusCode)
	}

	// Delete secret, then restore backup via HTTP POST /v1/admin/restore
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness2.adminServer.URL+"/v1/projects/app/envs/prod/secrets/token?path=/", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete secret = %d, want 204", resp.StatusCode)
	}
	restoreReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, harness2.adminServer.URL+"/v1/admin/restore", bytes.NewReader(backupBytes))
	if err != nil {
		t.Fatalf("build restore request: %v", err)
	}
	restoreReq.Header.Set("Authorization", "Bearer "+testBootstrapToken)
	restoreResp, err := client.Do(restoreReq)
	if err != nil {
		t.Fatalf("POST /v1/admin/restore failed: %v", err)
	}
	_ = restoreResp.Body.Close()
	if restoreResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/admin/restore = %d, want 200", restoreResp.StatusCode)
	}

	// Secret is back after restore!
	resp, body = doJSONRequest(t, client, http.MethodGet, harness2.adminServer.URL+"/v1/projects/app/envs/prod/secrets/token?path=/", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusOK || decodeResponse[model.SecretItem](t, body).Value != "persisted-secret-value" {
		t.Fatalf("expected restored secret value, got %d (%s)", resp.StatusCode, string(body))
	}

	// Rekey with rewrap_all=true via HTTP
	resp, body = doJSONRequest(t, client, http.MethodPost, harness2.adminServer.URL+"/v1/admin/rekey", testBootstrapToken, model.RekeyRequest{
		NewKEK:    kek2Hex,
		NewKEKID:  "kek-v2",
		RewrapAll: true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/admin/rekey = %d (%s)", resp.StatusCode, string(body))
	}
	rekeyResp := decodeResponse[model.RekeyResponse](t, body)
	if rekeyResp.ActiveKEKID != "kek-v2" || rekeyResp.RewrappedCount < 3 {
		t.Fatalf("unexpected rekey response: %+v", rekeyResp)
	}

	// Restart with new KEK decrypts everything cleanly
	harness3 := newTestHarness(t, sharedStore, kek2Hex, nil, nil)
	resp, body = doJSONRequest(t, client, http.MethodGet, harness3.adminServer.URL+"/v1/projects/app/envs/prod/secrets/token?path=/", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusOK || decodeResponse[model.SecretItem](t, body).Value != "persisted-secret-value" {
		t.Fatalf("secret failed after rekey restart: %d (%s)", resp.StatusCode, string(body))
	}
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
			AllowedLogins:     []string{"operator@example.com"},
		}
	})
	client := harness.workloadServer.Client()

	// Tailscale WhoIs header works on Admin listener for allowed login
	tsReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.adminServer.URL+"/v1/admin/status", nil)
	tsReq.Header.Set("Tailscale-User-Login", "operator@example.com")
	tsReq.Header.Set("Tailscale-User-Name", "Operator")
	tsResp, err := client.Do(tsReq)
	if err != nil {
		t.Fatalf("Tailscale admin request failed: %v", err)
	}
	_ = tsResp.Body.Close()
	if tsResp.StatusCode != http.StatusOK {
		t.Fatalf("Tailscale allowed login on admin listener = %d, want 200", tsResp.StatusCode)
	}

	// Unlisted Tailscale login returns 403
	tsDeniedReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.adminServer.URL+"/v1/admin/status", nil)
	tsDeniedReq.Header.Set("Tailscale-User-Login", "stranger@example.com")
	tsDeniedResp, err := client.Do(tsDeniedReq)
	if err != nil {
		t.Fatalf("Tailscale denied request failed: %v", err)
	}
	_ = tsDeniedResp.Body.Close()
	if tsDeniedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("Tailscale unlisted login = %d, want 403", tsDeniedResp.StatusCode)
	}

	// MaxBodyBytes enforces 413 Request Entity Too Large
	oversized := strings.Repeat("a", 512)
	resp, _ := doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/projects", testBootstrapToken, model.CreateProjectRequest{
		Slug:        "big",
		Description: oversized,
	})
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", resp.StatusCode)
	}

	// Trusted proxy X-Forwarded-For extraction and per-IP rate limiting on workload listener
	for attempt := 1; attempt <= 4; attempt++ {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.workloadServer.URL+"/v1/auth/whoami", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.77")
		rlResp, doErr := client.Do(req)
		if doErr != nil {
			t.Fatalf("rate limit request %d failed: %v", attempt, doErr)
		}
		_ = rlResp.Body.Close()
		if attempt <= 3 && rlResp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d unexpectedly rate limited", attempt)
		}
		if attempt == 4 {
			if rlResp.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("4th request from same IP = %d, want 429", rlResp.StatusCode)
			}
			if rlResp.Header.Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on 429 response")
			}
		}
	}

	// Different client IP via trusted proxy still gets its own rate limit bucket
	otherIPReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.workloadServer.URL+"/v1/auth/whoami", nil)
	otherIPReq.Header.Set("X-Forwarded-For", "203.0.113.99")
	otherIPResp, err := client.Do(otherIPReq)
	if err != nil {
		t.Fatalf("other IP request failed: %v", err)
	}
	_ = otherIPResp.Body.Close()
	if otherIPResp.StatusCode == http.StatusTooManyRequests {
		t.Fatalf("distinct client IP should not share rate limit bucket")
	}

	// Health probe is exempt from rate limit even from exhausted IP
	healthReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, harness.workloadServer.URL+"/v1/healthz", nil)
	healthReq.Header.Set("X-Forwarded-For", "198.51.100.77")
	healthResp, err := client.Do(healthReq)
	if err != nil {
		t.Fatalf("healthz request failed: %v", err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("healthz should not be rate limited, got %d", healthResp.StatusCode)
	}
}

func TestUntrustedProxyIgnoresSpoofedXFF(t *testing.T) {
	t.Parallel()

	request := httptest.NewRequest(http.MethodGet, "/v1/auth/whoami", nil)
	request.RemoteAddr = "198.51.100.55:44321"
	request.Header.Set("X-Forwarded-For", "10.0.0.1")
	request.Header.Set("X-Real-IP", "10.0.0.2")

	trusted, err := parseTrustedProxies([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatalf("parseTrustedProxies: %v", err)
	}
	if got := extractClientIP(request, trusted); got != "198.51.100.55" {
		t.Fatalf("extractClientIP honored spoofed headers from untrusted peer: got %q", got)
	}

	// Trusted proxy walks right-to-left skipping trusted hops
	proxied := httptest.NewRequest(http.MethodGet, "/v1/auth/whoami", nil)
	proxied.RemoteAddr = "127.0.0.1:54321"
	proxied.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.8, 127.0.0.1")
	if got := extractClientIP(proxied, trusted); got != "203.0.113.8" {
		t.Fatalf("extractClientIP right-to-left walk got %q, want 203.0.113.8", got)
	}
}

func TestPanicRecoveryAndStartShutdownLifecycle(t *testing.T) {
	t.Parallel()

	// Panic recovery never leaks panic details
	panicking := recoveryMiddleware(slog.New(slog.NewTextHandler(io.Discard, nil)), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("super-secret-value-must-not-leak")
	}))
	recorder := httptest.NewRecorder()
	panicking.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/test", nil))
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("panic recovery status = %d, want 500", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), "super-secret-value") {
		t.Fatalf("panic recovery leaked panic payload: %s", recorder.Body.String())
	}

	// Real TCP Start + graceful Shutdown on ephemeral ports
	key, _ := crypto.GenerateKey()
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
	if err != nil {
		t.Fatalf("vault.Open: %v", err)
	}
	defer func() { _ = vaultEngine.Close(context.Background()) }()

	srv, err := New(vaultEngine, cfg, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	doneChannel := make(chan error, 1)
	go func() {
		doneChannel <- srv.Start(runCtx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for srv.WorkloadAddr() == "" || srv.AdminAddr() == "" {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("timed out waiting for listeners to bind")
		}
		time.Sleep(10 * time.Millisecond)
	}

	resp, err := http.Get("http://" + srv.WorkloadAddr() + "/v1/healthz")
	if err != nil {
		cancel()
		t.Fatalf("GET bound workload healthz failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("bound workload healthz = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case startErr := <-doneChannel:
		if startErr != nil {
			t.Fatalf("server.Start returned error on graceful shutdown: %v", startErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for server.Start to shut down")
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
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("AllowAdminOnWorkload GET /v1/admin/status = %d, want 200", resp.StatusCode)
	}

	// Project CRUD + Environment CRUD + Folder CRUD + Secret Versions
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/projects", testBootstrapToken, model.CreateProjectRequest{
		Slug:        "platform",
		DisplayName: "Platform",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/admin/projects = %d, want 201", resp.StatusCode)
	}

	newDisplayName := "Platform Core"
	resp, body := doJSONRequest(t, client, http.MethodPatch, harness.adminServer.URL+"/v1/admin/projects/platform", testBootstrapToken, model.UpdateProjectRequest{
		DisplayName: &newDisplayName,
	})
	if resp.StatusCode != http.StatusOK || decodeResponse[model.Project](t, body).DisplayName != newDisplayName {
		t.Fatalf("PATCH project = %d (%s)", resp.StatusCode, string(body))
	}

	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/projects/platform/envs", testBootstrapToken, model.CreateEnvironmentRequest{
		Slug: "staging",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST env = %d, want 201", resp.StatusCode)
	}

	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/projects/platform/envs/staging/folders", testBootstrapToken, model.CreateFolderRequest{
		Path: "/services/auth",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST folder = %d, want 201", resp.StatusCode)
	}

	resp, body = doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/projects/platform/envs/staging/folders?path=/&recursive=true", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET folders = %d (%s)", resp.StatusCode, string(body))
	}
	folders := decodeResponse[model.ListFoldersResponse](t, body)
	if len(folders.Folders) != 3 {
		t.Fatalf("expected 3 folders (/, /services, /services/auth), got %+v", folders.Folders)
	}

	resp, _ = doJSONRequest(t, client, http.MethodPut, harness.adminServer.URL+"/v1/projects/platform/envs/staging/secrets/jwt_key", testBootstrapToken, model.PutSecretRequest{
		Path:  "/services/auth",
		Value: "v1-key",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT secret = %d, want 200", resp.StatusCode)
	}
	resp, body = doJSONRequest(t, client, http.MethodGet, harness.adminServer.URL+"/v1/projects/platform/envs/staging/secrets/jwt_key/versions?path=/services/auth&include_values=true", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET secret versions = %d (%s)", resp.StatusCode, string(body))
	}
	versions := decodeResponse[model.ListSecretVersionsResponse](t, body)
	if len(versions.Versions) != 1 || versions.Versions[0].Value != "v1-key" {
		t.Fatalf("unexpected versions response: %+v", versions)
	}

	// Non-empty folder delete -> 409, recursive -> 204
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/projects/platform/envs/staging/folders?path=/services&recursive=false", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("non-empty DELETE folder = %d, want 409", resp.StatusCode)
	}
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/projects/platform/envs/staging/folders?path=/services&recursive=true", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("recursive DELETE folder = %d, want 204", resp.StatusCode)
	}

	// Delete env + delete project
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/admin/projects/platform/envs/staging", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE env = %d, want 204", resp.StatusCode)
	}
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/admin/projects/platform", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE project = %d, want 204", resp.StatusCode)
	}

	// Identity CRUD + revoke-tokens + delete client secret
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities", testBootstrapToken, model.CreateIdentityRequest{
		ID:       "temp-id",
		Name:     "Temp Identity",
		AuthType: model.AuthTypeUniversal,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST identity = %d, want 201", resp.StatusCode)
	}
	resp, body = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities/temp-id/secrets", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST identity secret = %d, want 201", resp.StatusCode)
	}
	createdSecret := decodeResponse[model.CreateClientSecretResponse](t, body)

	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/admin/identities/temp-id/secrets/"+createdSecret.SecretID, testBootstrapToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE identity secret = %d, want 204", resp.StatusCode)
	}
	resp, _ = doJSONRequest(t, client, http.MethodPost, harness.adminServer.URL+"/v1/admin/identities/temp-id/revoke-tokens", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST revoke-tokens = %d, want 204", resp.StatusCode)
	}
	resp, _ = doJSONRequest(t, client, http.MethodDelete, harness.adminServer.URL+"/v1/admin/identities/temp-id", testBootstrapToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE identity = %d, want 204", resp.StatusCode)
	}
}

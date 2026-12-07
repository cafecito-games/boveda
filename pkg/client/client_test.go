// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cafecito-games/boveda/pkg/client"
)

func TestNewValidation(t *testing.T) {
	if _, err := client.New(""); err == nil {
		t.Fatal("expected error for empty base URL")
	}
	if _, err := client.New("ftp://example.com"); err == nil {
		t.Fatal("expected error for non-http scheme")
	}

	apiClient, err := client.New("https://boveda.example.com///")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, want := apiClient.BaseURL(), "https://boveda.example.com"; got != want {
		t.Fatalf("BaseURL() = %q, want %q", got, want)
	}
}

func TestHealthAndReady(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/healthz":
			writeJSON(t, writer, http.StatusOK, client.HealthResponse{
				Status:   "ok",
				Listener: client.ListenerWorkload,
				Version:  "1.0.0",
			})
		case "/v1/readyz":
			writeJSON(t, writer, http.StatusOK, client.HealthResponse{
				Status:   "ready",
				Listener: client.ListenerAdmin,
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL, client.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	health, err := apiClient.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if health.Status != "ok" || health.Listener != client.ListenerWorkload || health.Version != "1.0.0" {
		t.Fatalf("unexpected Health response: %+v", health)
	}

	ready, err := apiClient.Ready(context.Background())
	if err != nil {
		t.Fatalf("Ready: %v", err)
	}
	if ready.Status != "ready" || ready.Listener != client.ListenerAdmin {
		t.Fatalf("unexpected Ready response: %+v", ready)
	}
}

func TestUniversalAuthAndRefreshOnUnauthorized(t *testing.T) {
	var loginCalls atomic.Int32
	var whoAmICalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/auth/universal/login":
			var body client.LoginUniversalRequest
			decodeJSON(t, request.Body, &body)
			if body.ClientID != "id-1" || body.ClientSecret != "secret-1" {
				writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad credentials", "req-login")
				return
			}
			call := loginCalls.Add(1)
			token := "tok-v1"
			if call > 1 {
				token = "tok-v2"
			}
			writeJSON(t, writer, http.StatusOK, client.TokenResponse{
				AccessToken:  token,
				TokenType:    "Bearer",
				ExpiresAt:    time.Now().Add(15 * time.Minute).UTC(),
				MaxExpiresAt: time.Now().Add(2 * time.Hour).UTC(),
				IdentityID:   "id-1",
				IdentityName: "worker",
			})
		case "/v1/auth/whoami":
			call := whoAmICalls.Add(1)
			authHeader := request.Header.Get("Authorization")
			if call == 1 && authHeader == "Bearer tok-v1" {
				writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{
					IdentityID:   "id-1",
					IdentityName: "worker",
					AuthType:     client.AuthTypeUniversal,
				})
				return
			}
			if authHeader != "Bearer tok-v2" {
				writeErrorJSON(t, writer, http.StatusUnauthorized, "token_expired", "token expired", "req-exp")
				return
			}
			writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{
				IdentityID:   "id-1",
				IdentityName: "worker",
				AuthType:     client.AuthTypeUniversal,
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithUniversalAuth("id-1", "secret-1"),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	who, err := apiClient.WhoAmI(context.Background())
	if err != nil {
		t.Fatalf("first WhoAmI: %v", err)
	}
	if who.IdentityID != "id-1" {
		t.Fatalf("IdentityID = %q, want id-1", who.IdentityID)
	}
	if loginCalls.Load() != 1 {
		t.Fatalf("loginCalls = %d, want 1", loginCalls.Load())
	}

	// Second call receives 401 for tok-v1, automatically re-authenticates to tok-v2, and succeeds.
	who, err = apiClient.WhoAmI(context.Background())
	if err != nil {
		t.Fatalf("second WhoAmI after 401 refresh: %v", err)
	}
	if who.IdentityID != "id-1" {
		t.Fatalf("IdentityID = %q, want id-1", who.IdentityID)
	}
	if loginCalls.Load() != 2 {
		t.Fatalf("loginCalls = %d, want 2", loginCalls.Load())
	}
}

func TestTokenFileAuthRotationAndEmptyRejection(t *testing.T) {
	tempDir := t.TempDir()
	sinkPath := filepath.Join(tempDir, "agent-token")

	// Empty token file must be rejected with a clear error mentioning "token file".
	if err := os.WriteFile(sinkPath, []byte("   \n"), 0o600); err != nil {
		t.Fatalf("write empty sink: %v", err)
	}
	emptyClient, err := client.New("https://boveda.example.com", client.WithTokenFile(sinkPath))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = emptyClient.WhoAmI(context.Background())
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "token file") {
		t.Fatalf("expected error mentioning 'token file', got: %v", err)
	}

	// Start with an expired token, then rotate the file on the first 401 response.
	if err := os.WriteFile(sinkPath, []byte("stale-token\n"), 0o600); err != nil {
		t.Fatalf("write initial sink: %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.Header.Get("Authorization") {
		case "Bearer stale-token":
			if err := os.WriteFile(sinkPath, []byte("rotated-token\n"), 0o600); err != nil {
				t.Errorf("rotate sink: %v", err)
			}
			writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "stale token", "req-stale")
		case "Bearer rotated-token":
			writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{
				IdentityID:   "agent-1",
				IdentityName: "broker-agent",
			})
		default:
			writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "unexpected token", "req-bad")
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithTokenFile(sinkPath),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	who, err := apiClient.WhoAmI(context.Background())
	if err != nil {
		t.Fatalf("WhoAmI after sink rotation: %v", err)
	}
	if who.IdentityID != "agent-1" {
		t.Fatalf("IdentityID = %q, want agent-1", who.IdentityID)
	}
}

func TestGitHubOIDCDefaultAudienceAndLogin(t *testing.T) {
	var githubCalls atomic.Int32
	var receivedAudience string
	var receivedGitHubAuth string

	githubServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		call := githubCalls.Add(1)
		receivedAudience = request.URL.Query().Get("audience")
		receivedGitHubAuth = request.Header.Get("Authorization")
		if call == 1 {
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writeJSON(t, writer, http.StatusOK, map[string]string{
			"value": "mock.github.jwt",
		})
	}))
	defer githubServer.Close()

	var receivedOIDCLogin client.LoginOIDCRequest
	bovedaServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/auth/oidc/login":
			decodeJSON(t, request.Body, &receivedOIDCLogin)
			writeJSON(t, writer, http.StatusOK, client.TokenResponse{
				AccessToken: "oidc-session-token",
				TokenType:   "Bearer",
				IdentityID:  receivedOIDCLogin.IdentityID,
			})
		case "/v1/auth/whoami":
			if request.Header.Get("Authorization") != "Bearer oidc-session-token" {
				writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "missing bearer", "req-1")
				return
			}
			writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{
				IdentityID: "gha-ci",
				AuthType:   client.AuthTypeOIDC,
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer bovedaServer.Close()

	t.Setenv("BOVEDA_OIDC_JWT", "")
	t.Setenv("BOVEDA_OIDC_AUDIENCE", "")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", githubServer.URL+"/oidc?existing=1")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "gh-req-secret")

	apiClient, err := client.New(bovedaServer.URL,
		client.WithHTTPClient(bovedaServer.Client()),
		client.WithRetryBaseDelay(time.Millisecond),
		client.WithGitHubOIDC("gha-ci", ""),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	who, err := apiClient.WhoAmI(context.Background())
	if err != nil {
		t.Fatalf("WhoAmI with GitHub OIDC: %v", err)
	}
	if who.IdentityID != "gha-ci" {
		t.Fatalf("IdentityID = %q, want gha-ci", who.IdentityID)
	}
	if receivedAudience != bovedaServer.URL {
		t.Fatalf("GitHub OIDC audience = %q, want client BaseURL %q", receivedAudience, bovedaServer.URL)
	}
	if receivedGitHubAuth != "bearer gh-req-secret" {
		t.Fatalf("GitHub OIDC auth header = %q, want 'bearer gh-req-secret'", receivedGitHubAuth)
	}
	if receivedOIDCLogin.IdentityID != "gha-ci" || receivedOIDCLogin.JWT != "mock.github.jwt" {
		t.Fatalf("unexpected LoginOIDC payload: %+v", receivedOIDCLogin)
	}
	if githubCalls.Load() != 2 {
		t.Fatalf("expected 2 GitHub OIDC attempts (retry on 503), got %d", githubCalls.Load())
	}
}

func TestNewFromEnvModes(t *testing.T) {
	clearBovedaEnv := func(t *testing.T) {
		t.Helper()
		for _, key := range []string{
			"BOVEDA_URL",
			"BOVEDA_TOKEN",
			"BOVEDA_TOKEN_FILE",
			"BOVEDA_CLIENT_ID",
			"BOVEDA_CLIENT_SECRET",
			"BOVEDA_IDENTITY_ID",
			"BOVEDA_OIDC_AUDIENCE",
			"BOVEDA_OIDC_JWT",
			"ACTIONS_ID_TOKEN_REQUEST_URL",
			"ACTIONS_ID_TOKEN_REQUEST_TOKEN",
		} {
			t.Setenv(key, "")
		}
	}

	t.Run("missing url", func(t *testing.T) {
		clearBovedaEnv(t)
		if _, err := client.NewFromEnv(); err == nil {
			t.Fatal("expected error when BOVEDA_URL is unset")
		}
	})

	t.Run("missing credentials", func(t *testing.T) {
		clearBovedaEnv(t)
		t.Setenv("BOVEDA_URL", "https://boveda.example.com")
		if _, err := client.NewFromEnv(); err == nil {
			t.Fatal("expected error when no credentials are set")
		}
	})

	t.Run("preminted OIDC JWT", func(t *testing.T) {
		clearBovedaEnv(t)
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			switch request.URL.Path {
			case "/v1/auth/oidc/login":
				var payload client.LoginOIDCRequest
				decodeJSON(t, request.Body, &payload)
				if payload.IdentityID != "ci-1" || payload.JWT != "preminted.jwt.value" {
					writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad oidc", "")
					return
				}
				writeJSON(t, writer, http.StatusOK, client.TokenResponse{AccessToken: "jwt-tok"})
			case "/v1/auth/whoami":
				if request.Header.Get("Authorization") != "Bearer jwt-tok" {
					writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad token", "")
					return
				}
				writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{IdentityID: "ci-1"})
			default:
				http.NotFound(writer, request)
			}
		}))
		defer server.Close()

		t.Setenv("BOVEDA_URL", server.URL)
		t.Setenv("BOVEDA_IDENTITY_ID", "ci-1")
		t.Setenv("BOVEDA_OIDC_JWT", "preminted.jwt.value")

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		if err != nil {
			t.Fatalf("NewFromEnv: %v", err)
		}
		who, err := apiClient.WhoAmI(context.Background())
		if err != nil {
			t.Fatalf("WhoAmI: %v", err)
		}
		if who.IdentityID != "ci-1" {
			t.Fatalf("IdentityID = %q, want ci-1", who.IdentityID)
		}
	})

	t.Run("static token", func(t *testing.T) {
		clearBovedaEnv(t)
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.Header.Get("Authorization") != "Bearer static-env-tok" {
				writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad token", "")
				return
			}
			writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{IdentityID: "static-1"})
		}))
		defer server.Close()

		t.Setenv("BOVEDA_URL", server.URL)
		t.Setenv("BOVEDA_TOKEN", "static-env-tok")

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		if err != nil {
			t.Fatalf("NewFromEnv: %v", err)
		}
		who, err := apiClient.WhoAmI(context.Background())
		if err != nil {
			t.Fatalf("WhoAmI: %v", err)
		}
		if who.IdentityID != "static-1" {
			t.Fatalf("IdentityID = %q, want static-1", who.IdentityID)
		}
	})
}

func TestRetriesOn503And429AndNoRetryOn4xx(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/auth/whoami":
			attempt := attempts.Add(1)
			switch attempt {
			case 1:
				writeErrorJSON(t, writer, http.StatusServiceUnavailable, "unavailable", "try again", "req-1")
			case 2:
				writeErrorJSON(t, writer, http.StatusTooManyRequests, "rate_limited", "slow down", "req-2")
			default:
				writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{IdentityID: "ok-after-retry"})
			}
		case "/v1/admin/projects/missing":
			attempts.Add(1)
			writeErrorJSON(t, writer, http.StatusNotFound, "not_found", "project not found", "req-404")
		case "/v1/admin/projects/conflict":
			attempts.Add(1)
			writeErrorJSON(t, writer, http.StatusConflict, "already_exists", "project exists", "req-409")
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithToken("tok"),
		client.WithMaxAttempts(4),
		client.WithRetryBaseDelay(time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	who, err := apiClient.WhoAmI(context.Background())
	if err != nil {
		t.Fatalf("WhoAmI should succeed after retries: %v", err)
	}
	if who.IdentityID != "ok-after-retry" || attempts.Load() != 3 {
		t.Fatalf("got identity=%q attempts=%d, want ok-after-retry / 3", who.IdentityID, attempts.Load())
	}

	attempts.Store(0)
	_, err = apiClient.GetProject(context.Background(), "missing")
	if !client.IsNotFound(err) {
		t.Fatalf("expected IsNotFound, got: %v", err)
	}
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || !apiErr.IsNotFound() || apiErr.Code != "not_found" || apiErr.RequestID != "req-404" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
	if attempts.Load() != 1 {
		t.Fatalf("404 must not be retried; attempts = %d", attempts.Load())
	}

	attempts.Store(0)
	_, err = apiClient.GetProject(context.Background(), "conflict")
	if !client.IsConflict(err) {
		t.Fatalf("expected IsConflict, got: %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("409 must not be retried; attempts = %d", attempts.Load())
	}
}

func TestExactByteSecretRoundTripAndFolderCache(t *testing.T) {
	type secretKey struct {
		path string
		name string
	}
	store := map[secretKey]client.SecretItem{}
	var listCalls atomic.Int32
	var getCalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer tok" {
			writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad token", "")
			return
		}
		switch {
		case request.Method == http.MethodPut && strings.HasPrefix(request.URL.Path, "/v1/projects/uzirctl/envs/prod/secrets/"):
			name := strings.TrimPrefix(request.URL.Path, "/v1/projects/uzirctl/envs/prod/secrets/")
			var req client.PutSecretRequest
			decodeJSON(t, request.Body, &req)
			raw, err := client.DecodeSecretBytes(req.Value, req.Encoding)
			if err != nil {
				writeErrorJSON(t, writer, http.StatusBadRequest, "invalid_input", err.Error(), "")
				return
			}
			key := secretKey{path: req.Path, name: name}
			prev := store[key]
			item := client.SecretItem{
				SecretMetadata: client.SecretMetadata{
					Project:     "uzirctl",
					Environment: "prod",
					Path:        req.Path,
					Name:        name,
					Version:     prev.Version + 1,
					ByteLength:  len(raw),
				},
				Value:    req.Value,
				Encoding: req.Encoding,
				HasValue: true,
			}
			store[key] = item
			writeJSON(t, writer, http.StatusOK, item)

		case request.Method == http.MethodGet && request.URL.Path == "/v1/projects/uzirctl/envs/prod/secrets":
			listCalls.Add(1)
			folderPath := request.URL.Query().Get("path")
			includeValues := request.URL.Query().Get("include_values") == "true"
			items := make([]client.SecretItem, 0)
			for key, item := range store {
				if key.path != folderPath {
					continue
				}
				if !includeValues {
					item.Value = ""
					item.Encoding = ""
					item.HasValue = false
				}
				items = append(items, item)
			}
			writeJSON(t, writer, http.StatusOK, client.ListSecretsResponse{
				Project:     "uzirctl",
				Environment: "prod",
				Path:        folderPath,
				Secrets:     items,
			})

		case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/v1/projects/uzirctl/envs/prod/secrets/"):
			getCalls.Add(1)
			name := strings.TrimPrefix(request.URL.Path, "/v1/projects/uzirctl/envs/prod/secrets/")
			folderPath := request.URL.Query().Get("path")
			item, ok := store[secretKey{path: folderPath, name: name}]
			if !ok {
				writeErrorJSON(t, writer, http.StatusNotFound, "not_found", "missing", "")
				return
			}
			writeJSON(t, writer, http.StatusOK, item)

		case request.Method == http.MethodDelete && strings.HasPrefix(request.URL.Path, "/v1/projects/uzirctl/envs/prod/secrets/"):
			name := strings.TrimPrefix(request.URL.Path, "/v1/projects/uzirctl/envs/prod/secrets/")
			folderPath := request.URL.Query().Get("path")
			delete(store, secretKey{path: folderPath, name: name})
			writer.WriteHeader(http.StatusNoContent)

		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithToken("tok"),
		client.WithFolderCache(true),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()

	// Exact-byte UTF-8 secret with leading/trailing spaces and trailing newlines.
	utf8Secret := []byte("  -----BEGIN KEY-----\nline1\nline2  \n\n")
	writtenUTF8, err := apiClient.PutSecretBytes(ctx, "uzirctl", "prod", "/deploy", "pem_key", utf8Secret, true)
	if err != nil {
		t.Fatalf("PutSecretBytes utf8: %v", err)
	}
	if writtenUTF8.Encoding != client.EncodingUTF8 {
		t.Fatalf("utf8 encoding = %q, want %q", writtenUTF8.Encoding, client.EncodingUTF8)
	}

	// Exact-byte non-UTF-8 binary payload (must encode as base64).
	binarySecret := []byte{0x00, 0xff, 0xfe, 0x80, 0x10, 0x20, 0x0a}
	writtenBin, err := apiClient.PutSecretBytes(ctx, "uzirctl", "prod", "/deploy", "raw_bin", binarySecret, true)
	if err != nil {
		t.Fatalf("PutSecretBytes binary: %v", err)
	}
	if writtenBin.Encoding != client.EncodingBase64 {
		t.Fatalf("binary encoding = %q, want %q", writtenBin.Encoding, client.EncodingBase64)
	}
	if writtenBin.Value != base64.StdEncoding.EncodeToString(binarySecret) {
		t.Fatalf("unexpected base64 payload: %q", writtenBin.Value)
	}

	// Reading both secrets should trigger exactly ONE ListSecrets call due to folder cache.
	gotUTF8, err := apiClient.GetSecretBytes(ctx, "uzirctl", "prod", "/deploy", "pem_key", 0)
	if err != nil {
		t.Fatalf("GetSecretBytes pem_key: %v", err)
	}
	if !bytes.Equal(gotUTF8, utf8Secret) {
		t.Fatalf("utf8 round-trip mismatch: got %q, want %q", gotUTF8, utf8Secret)
	}

	gotBin, err := apiClient.GetSecretBytes(ctx, "uzirctl", "prod", "/deploy", "raw_bin", 0)
	if err != nil {
		t.Fatalf("GetSecretBytes raw_bin: %v", err)
	}
	if !bytes.Equal(gotBin, binarySecret) {
		t.Fatalf("binary round-trip mismatch: got %x, want %x", gotBin, binarySecret)
	}
	if listCalls.Load() != 1 || getCalls.Load() != 0 {
		t.Fatalf("expected 1 list call and 0 get calls, got list=%d get=%d", listCalls.Load(), getCalls.Load())
	}

	// Missing key should be served from cache as 404 without extra network round-trips.
	_, err = apiClient.GetSecret(ctx, "uzirctl", "prod", "/deploy", "does_not_exist", 0)
	if !client.IsNotFound(err) {
		t.Fatalf("expected IsNotFound for missing key, got %v", err)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("expected listCalls still 1, got %d", listCalls.Load())
	}

	// Explicit version > 0 bypasses latest folder cache and hits GET endpoint directly.
	versioned, err := apiClient.GetSecret(ctx, "uzirctl", "prod", "/deploy", "pem_key", 1)
	if err != nil {
		t.Fatalf("GetSecret version 1: %v", err)
	}
	if versioned.Version != 1 || getCalls.Load() != 1 {
		t.Fatalf("expected version=1 and getCalls=1, got version=%d getCalls=%d", versioned.Version, getCalls.Load())
	}

	// Updating a secret invalidates the folder cache automatically.
	updatedPayload := []byte("updated-value ")
	if _, err := apiClient.PutSecretBytes(ctx, "uzirctl", "prod", "/deploy", "pem_key", updatedPayload, false); err != nil {
		t.Fatalf("PutSecretBytes update: %v", err)
	}
	gotUpdated, err := apiClient.GetSecretBytes(ctx, "uzirctl", "prod", "/deploy", "pem_key", 0)
	if err != nil {
		t.Fatalf("GetSecretBytes after invalidation: %v", err)
	}
	if !bytes.Equal(gotUpdated, updatedPayload) {
		t.Fatalf("got %q, want %q", gotUpdated, updatedPayload)
	}
	if listCalls.Load() != 2 {
		t.Fatalf("expected 2 list calls after cache invalidation, got %d", listCalls.Load())
	}

	// Deleting a secret invalidates the folder cache.
	if err := apiClient.DeleteSecret(ctx, "uzirctl", "prod", "/deploy", "raw_bin"); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if _, err := apiClient.GetSecret(ctx, "uzirctl", "prod", "/deploy", "raw_bin", 0); !client.IsNotFound(err) {
		t.Fatalf("expected IsNotFound after delete, got %v", err)
	}
	if listCalls.Load() != 3 {
		t.Fatalf("expected 3 list calls after delete invalidation, got %d", listCalls.Load())
	}

	// Metadata-only item without value must fail RawBytes() when ByteLength > 0.
	metaOnly := client.SecretItem{
		SecretMetadata: client.SecretMetadata{Name: "meta", ByteLength: 10},
	}
	if _, err := metaOnly.RawBytes(); err == nil {
		t.Fatal("expected RawBytes error on metadata-only secret")
	}
}

func TestRenewAndRevokeToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/auth/token/renew":
			if request.Header.Get("Authorization") != "Bearer initial-tok" {
				writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "cannot renew", "")
				return
			}
			writeJSON(t, writer, http.StatusOK, client.TokenResponse{
				AccessToken:  "renewed-tok",
				TokenType:    "Bearer",
				ExpiresAt:    time.Now().Add(15 * time.Minute).UTC(),
				MaxExpiresAt: time.Now().Add(2 * time.Hour).UTC(),
				IdentityID:   "id-1",
			})
		case "/v1/auth/token/revoke":
			if request.Header.Get("Authorization") != "Bearer renewed-tok" {
				writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "wrong token", "")
				return
			}
			writer.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithToken("initial-tok"),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	renewed, err := apiClient.RenewToken(context.Background())
	if err != nil {
		t.Fatalf("RenewToken: %v", err)
	}
	if renewed.AccessToken != "renewed-tok" {
		t.Fatalf("AccessToken = %q, want renewed-tok", renewed.AccessToken)
	}

	if err := apiClient.RevokeToken(context.Background()); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
}

func TestFoldersVersionsRollbackAndAdminEndpoints(t *testing.T) {
	backupBundle := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03}
	var seenAuditQuery string

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer admin-tok" {
			writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "missing admin token", "")
			return
		}
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/projects/p1/envs/prod/folders":
			writeJSON(t, writer, http.StatusOK, client.ListFoldersResponse{
				Project:     "p1",
				Environment: "prod",
				Path:        request.URL.Query().Get("path"),
				Folders:     []client.FolderInfo{{Path: "/deploy", SecretCount: 2}},
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/projects/p1/envs/prod/folders":
			writeJSON(t, writer, http.StatusCreated, client.FolderInfo{Path: "/deploy/sub"})
		case request.Method == http.MethodDelete && request.URL.Path == "/v1/projects/p1/envs/prod/folders":
			writer.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodGet && request.URL.Path == "/v1/projects/p1/envs/prod/secrets/k1/versions":
			writeJSON(t, writer, http.StatusOK, client.ListSecretVersionsResponse{
				Project:        "p1",
				Environment:    "prod",
				Path:           "/",
				Name:           "k1",
				CurrentVersion: 2,
				Versions:       []client.SecretVersionSummary{{Version: 1}, {Version: 2}},
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/projects/p1/envs/prod/secrets/k1/rollback":
			writeJSON(t, writer, http.StatusOK, client.SecretItem{
				SecretMetadata: client.SecretMetadata{Name: "k1", Version: 3},
				Value:          "old-val",
				Encoding:       client.EncodingUTF8,
				HasValue:       true,
			})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/status":
			writeJSON(t, writer, http.StatusOK, client.VaultStatusResponse{
				Version:       "1.0.0",
				StorageDriver: "s3",
				ActiveKEKID:   "kek-v1",
				ProjectCount:  1,
			})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/projects":
			writeJSON(t, writer, http.StatusOK, client.ListProjectsResponse{
				Projects: []client.Project{{Slug: "p1"}},
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/projects":
			writeJSON(t, writer, http.StatusCreated, client.Project{Slug: "p1", DisplayName: "Project 1"})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/projects/p1":
			writeJSON(t, writer, http.StatusOK, client.Project{Slug: "p1"})
		case request.Method == http.MethodPatch && request.URL.Path == "/v1/admin/projects/p1":
			writeJSON(t, writer, http.StatusOK, client.Project{Slug: "p1", DisplayName: "Updated"})
		case request.Method == http.MethodDelete && request.URL.Path == "/v1/admin/projects/p1":
			writer.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/projects/p1/envs":
			writeJSON(t, writer, http.StatusCreated, client.Environment{Slug: "staging"})
		case request.Method == http.MethodDelete && request.URL.Path == "/v1/admin/projects/p1/envs/staging":
			writer.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/identities":
			writeJSON(t, writer, http.StatusOK, client.ListIdentitiesResponse{
				Identities: []client.Identity{{ID: "id-1", Name: "svc"}},
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities":
			writeJSON(t, writer, http.StatusCreated, client.Identity{ID: "id-1", Name: "svc"})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/identities/id-1":
			writeJSON(t, writer, http.StatusOK, client.Identity{ID: "id-1", Name: "svc"})
		case request.Method == http.MethodPatch && request.URL.Path == "/v1/admin/identities/id-1":
			writeJSON(t, writer, http.StatusOK, client.Identity{ID: "id-1", Name: "svc-2"})
		case request.Method == http.MethodDelete && request.URL.Path == "/v1/admin/identities/id-1":
			writer.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities/id-1/secrets":
			writeJSON(t, writer, http.StatusCreated, client.CreateClientSecretResponse{
				SecretID:     "sec-1",
				ClientID:     "id-1",
				ClientSecret: "bvd_cs_secret",
			})
		case request.Method == http.MethodDelete && request.URL.Path == "/v1/admin/identities/id-1/secrets/sec-1":
			writer.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities/id-1/revoke-tokens":
			writer.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/policies/check":
			writeJSON(t, writer, http.StatusOK, client.PolicyCheckResponse{Allowed: true, Reason: "matched allow rule"})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/oidc/simulate":
			writeJSON(t, writer, http.StatusOK, client.OIDCSimulateResponse{
				Allowed: true,
				Checks:  []client.OIDCCheckResult{{Name: "issuer", Passed: true}},
			})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/audit":
			seenAuditQuery = request.URL.RawQuery
			writeJSON(t, writer, http.StatusOK, client.ListAuditResponse{
				Events: []client.AuditEvent{{ID: "evt-1", Action: "secret.read", Outcome: "allow"}},
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/rekey":
			writeJSON(t, writer, http.StatusOK, client.RekeyResponse{
				PreviousKEKID:  "kek-v1",
				ActiveKEKID:    "kek-v2",
				RewrappedCount: 3,
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/backup":
			writer.Header().Set("Content-Type", "application/octet-stream")
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(backupBundle)
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/restore":
			if request.Header.Get("Content-Type") != "application/octet-stream" {
				writeErrorJSON(t, writer, http.StatusBadRequest, "bad_content_type", "expected octet-stream", "")
				return
			}
			body, _ := io.ReadAll(request.Body)
			if !bytes.Equal(body, backupBundle) {
				writeErrorJSON(t, writer, http.StatusBadRequest, "corrupt", "bundle mismatch", "")
				return
			}
			writeJSON(t, writer, http.StatusOK, client.VaultStatusResponse{
				Version:      "1.0.0",
				ActiveKEKID:  "kek-v2",
				ProjectCount: 2,
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithToken("admin-tok"),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	folders, err := apiClient.ListFolders(ctx, "p1", "prod", "/", true)
	if err != nil || len(folders.Folders) != 1 {
		t.Fatalf("ListFolders: %+v, err=%v", folders, err)
	}
	createdFolder, err := apiClient.CreateFolder(ctx, "p1", "prod", "/deploy/sub")
	if err != nil || createdFolder.Path != "/deploy/sub" {
		t.Fatalf("CreateFolder: %+v, err=%v", createdFolder, err)
	}
	if err := apiClient.DeleteFolder(ctx, "p1", "prod", "/deploy/sub", false); err != nil {
		t.Fatalf("DeleteFolder: %v", err)
	}
	versions, err := apiClient.ListSecretVersions(ctx, "p1", "prod", "/", "k1", false)
	if err != nil || versions.CurrentVersion != 2 {
		t.Fatalf("ListSecretVersions: %+v, err=%v", versions, err)
	}
	rolledBack, err := apiClient.RollbackSecret(ctx, "p1", "prod", "k1", client.RollbackSecretRequest{TargetVersion: 1})
	if err != nil || rolledBack.Version != 3 {
		t.Fatalf("RollbackSecret: %+v, err=%v", rolledBack, err)
	}

	status, err := apiClient.Status(ctx)
	if err != nil || status.ActiveKEKID != "kek-v1" {
		t.Fatalf("Status: %+v, err=%v", status, err)
	}
	if projects, err := apiClient.ListProjects(ctx); err != nil || len(projects.Projects) != 1 {
		t.Fatalf("ListProjects: %+v, err=%v", projects, err)
	}
	if project, err := apiClient.CreateProject(ctx, client.CreateProjectRequest{Slug: "p1"}); err != nil || project.Slug != "p1" {
		t.Fatalf("CreateProject: %+v, err=%v", project, err)
	}
	if project, err := apiClient.GetProject(ctx, "p1"); err != nil || project.Slug != "p1" {
		t.Fatalf("GetProject: %+v, err=%v", project, err)
	}
	updatedName := "Updated"
	if project, err := apiClient.UpdateProject(ctx, "p1", client.UpdateProjectRequest{DisplayName: &updatedName}); err != nil || project.DisplayName != "Updated" {
		t.Fatalf("UpdateProject: %+v, err=%v", project, err)
	}
	if env, err := apiClient.CreateEnvironment(ctx, "p1", client.CreateEnvironmentRequest{Slug: "staging"}); err != nil || env.Slug != "staging" {
		t.Fatalf("CreateEnvironment: %+v, err=%v", env, err)
	}
	if err := apiClient.DeleteEnvironment(ctx, "p1", "staging"); err != nil {
		t.Fatalf("DeleteEnvironment: %v", err)
	}
	if err := apiClient.DeleteProject(ctx, "p1"); err != nil {
		t.Fatalf("DeleteProject: %v", err)
	}

	if identities, err := apiClient.ListIdentities(ctx); err != nil || len(identities.Identities) != 1 {
		t.Fatalf("ListIdentities: %+v, err=%v", identities, err)
	}
	if identity, err := apiClient.CreateIdentity(ctx, client.CreateIdentityRequest{Name: "svc", AuthType: client.AuthTypeUniversal}); err != nil || identity.ID != "id-1" {
		t.Fatalf("CreateIdentity: %+v, err=%v", identity, err)
	}
	if identity, err := apiClient.GetIdentity(ctx, "id-1"); err != nil || identity.ID != "id-1" {
		t.Fatalf("GetIdentity: %+v, err=%v", identity, err)
	}
	newIdentityName := "svc-2"
	if identity, err := apiClient.UpdateIdentity(ctx, "id-1", client.UpdateIdentityRequest{Name: &newIdentityName}); err != nil || identity.Name != "svc-2" {
		t.Fatalf("UpdateIdentity: %+v, err=%v", identity, err)
	}
	if minted, err := apiClient.CreateClientSecret(ctx, "id-1", client.CreateClientSecretRequest{Description: "primary"}); err != nil || minted.ClientSecret != "bvd_cs_secret" {
		t.Fatalf("CreateClientSecret: %+v, err=%v", minted, err)
	}
	if err := apiClient.RevokeClientSecret(ctx, "id-1", "sec-1"); err != nil {
		t.Fatalf("RevokeClientSecret: %v", err)
	}
	if err := apiClient.RevokeIdentityTokens(ctx, "id-1"); err != nil {
		t.Fatalf("RevokeIdentityTokens: %v", err)
	}
	if err := apiClient.DeleteIdentity(ctx, "id-1"); err != nil {
		t.Fatalf("DeleteIdentity: %v", err)
	}

	policyCheck, err := apiClient.CheckPolicy(ctx, client.PolicyCheckRequest{
		IdentityID: "id-1", Action: client.ActionRead, Project: "p1", Environment: "prod", Path: "/deploy/key",
	})
	if err != nil || !policyCheck.Allowed {
		t.Fatalf("CheckPolicy: %+v, err=%v", policyCheck, err)
	}
	oidcSim, err := apiClient.SimulateOIDC(ctx, client.OIDCSimulateRequest{
		IdentityID: "id-1", Claims: map[string]any{"repository": "cafecito-games/uzir"},
	})
	if err != nil || !oidcSim.Allowed {
		t.Fatalf("SimulateOIDC: %+v, err=%v", oidcSim, err)
	}

	since := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	until := time.Date(2026, 5, 1, 11, 0, 0, 0, time.UTC)
	auditResp, err := apiClient.QueryAudit(ctx, client.AuditFilter{
		Since:   since,
		Until:   until,
		Actor:   "id-1",
		Project: "p1",
		Action:  "secret.read",
		Outcome: "allow",
		Limit:   50,
	})
	if err != nil || len(auditResp.Events) != 1 {
		t.Fatalf("QueryAudit: %+v, err=%v", auditResp, err)
	}
	for _, expectedParam := range []string{"actor=id-1", "project=p1", "action=secret.read", "outcome=allow", "limit=50", "since=2026-05-01T10%3A00%3A00Z", "until=2026-05-01T11%3A00%3A00Z"} {
		if !strings.Contains(seenAuditQuery, expectedParam) {
			t.Fatalf("audit query %q missing %q", seenAuditQuery, expectedParam)
		}
	}

	rekeyResp, err := apiClient.Rekey(ctx, client.RekeyRequest{NewKEK: "deadbeef", NewKEKID: "kek-v2", RewrapAll: true})
	if err != nil || rekeyResp.ActiveKEKID != "kek-v2" {
		t.Fatalf("Rekey: %+v, err=%v", rekeyResp, err)
	}

	exported, err := apiClient.ExportBackup(ctx)
	if err != nil || !bytes.Equal(exported, backupBundle) {
		t.Fatalf("ExportBackup: got %x, err=%v", exported, err)
	}
	restoredStatus, err := apiClient.RestoreBackup(ctx, exported)
	if err != nil || restoredStatus.ProjectCount != 2 {
		t.Fatalf("RestoreBackup: %+v, err=%v", restoredStatus, err)
	}
}

func writeJSON(t *testing.T, writer http.ResponseWriter, statusCode int, value any) {
	t.Helper()
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(statusCode)
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		t.Fatalf("encode json: %v", err)
	}
}

func writeErrorJSON(t *testing.T, writer http.ResponseWriter, statusCode int, code, message, requestID string) {
	t.Helper()
	writeJSON(t, writer, statusCode, map[string]string{
		"error":      message,
		"code":       code,
		"request_id": requestID,
	})
}

func decodeJSON(t *testing.T, reader io.Reader, target any) {
	t.Helper()
	if err := json.NewDecoder(reader).Decode(target); err != nil {
		t.Fatalf("decode json: %v", err)
	}
}

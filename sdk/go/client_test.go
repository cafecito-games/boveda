// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func TestNewValidation(t *testing.T) {
	_, err := client.New("")
	require.Error(t, err, "expected error for empty base URL")

	_, err = client.New("ftp://example.com")
	require.Error(t, err, "expected error for non-http scheme")

	apiClient, err := client.New("https://boveda.example.com///")
	require.NoError(t, err)
	assert.Equal(t, "https://boveda.example.com", apiClient.BaseURL())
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
	require.NoError(t, err)

	health, err := apiClient.Health(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "ok", health.Status)
	assert.Equal(t, client.ListenerWorkload, health.Listener)
	assert.Equal(t, "1.0.0", health.Version)

	ready, err := apiClient.Ready(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "ready", ready.Status)
	assert.Equal(t, client.ListenerAdmin, ready.Listener)
}

func TestResponseBodiesAreBounded(t *testing.T) {
	const limit = 2048

	// Count what the client reads, so the assertion measures its buffering rather
	// than socket buffers, and serve a body one byte past the limit.
	counter := &countingBodyTransport{}
	apiClient, err := client.New(
		"https://boveda.example.com",
		client.WithHTTPClient(&http.Client{Transport: counter}),
		client.WithMaxResponseBytes(limit),
		client.WithMaxAttempts(1),
	)
	require.NoError(t, err)

	_, err = apiClient.Health(context.Background())
	require.ErrorIs(t, err, client.ErrResponseTooLarge)
	assert.LessOrEqual(t, counter.bytesRead.Load(), int64(limit+1), "read past limit+1 bytes")

	// A body at the limit still parses.
	payload := append([]byte(`{"status":"ok","listener":"workload","version":"`), bytes.Repeat([]byte("v"), 64)...)
	payload = append(payload, []byte(`"}`)...)
	exact := &fixedBodyTransport{payload: payload}
	exactClient, err := client.New(
		"https://boveda.example.com",
		client.WithHTTPClient(&http.Client{Transport: exact}),
		client.WithMaxResponseBytes(int64(len(payload))),
	)
	require.NoError(t, err)
	health, err := exactClient.Health(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "ok", health.Status)
}

type countingBodyTransport struct {
	bytesRead atomic.Int64
}

func (t *countingBodyTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(&countingEndlessBody{transport: t}),
		Request:    request,
	}, nil
}

type countingEndlessBody struct {
	transport *countingBodyTransport
}

func (b *countingEndlessBody) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = ' '
	}
	b.transport.bytesRead.Add(int64(len(buffer)))
	return len(buffer), nil
}

type fixedBodyTransport struct {
	payload []byte
}

func (t *fixedBodyTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(t.payload)),
		Request:    request,
	}, nil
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
	require.NoError(t, err)

	who, err := apiClient.WhoAmI(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "id-1", who.IdentityID)
	assert.Equal(t, int32(1), loginCalls.Load())

	// Second call receives 401 for tok-v1, automatically re-authenticates to tok-v2, and succeeds.
	who, err = apiClient.WhoAmI(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "id-1", who.IdentityID)
	assert.Equal(t, int32(2), loginCalls.Load())
}

func TestTokenFileAuthRotationAndEmptyRejection(t *testing.T) {
	tempDir := t.TempDir()
	sinkPath := filepath.Join(tempDir, "agent-token")

	// Empty token file must be rejected with a clear error mentioning "token file".
	require.NoError(t, os.WriteFile(sinkPath, []byte("   \n"), 0o600))
	emptyClient, err := client.New("https://boveda.example.com", client.WithTokenFile(sinkPath))
	require.NoError(t, err)
	_, err = emptyClient.WhoAmI(context.Background())
	require.Error(t, err)
	assert.Contains(t, strings.ToLower(err.Error()), "token file")

	// Start with an expired token, then rotate the file on the first 401 response.
	require.NoError(t, os.WriteFile(sinkPath, []byte("stale-token\n"), 0o600))

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.Header.Get("Authorization") {
		case "Bearer stale-token":
			assert.NoError(t, os.WriteFile(sinkPath, []byte("rotated-token\n"), 0o600))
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
	require.NoError(t, err)

	who, err := apiClient.WhoAmI(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "agent-1", who.IdentityID)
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
	require.NoError(t, err)

	who, err := apiClient.WhoAmI(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "gha-ci", who.IdentityID)
	assert.Equal(t, bovedaServer.URL, receivedAudience)
	assert.Equal(t, "bearer gh-req-secret", receivedGitHubAuth)
	assert.Equal(t, "gha-ci", receivedOIDCLogin.IdentityID)
	assert.Equal(t, "mock.github.jwt", receivedOIDCLogin.JWT)
	assert.Equal(t, int32(2), githubCalls.Load())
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
			"BOVEDA_PROFILE",
			"ACTIONS_ID_TOKEN_REQUEST_URL",
			"ACTIONS_ID_TOKEN_REQUEST_TOKEN",
		} {
			t.Setenv(key, "")
		}
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	}

	t.Run("missing url", func(t *testing.T) {
		clearBovedaEnv(t)
		_, err := client.NewFromEnv()
		require.Error(t, err, "expected error when BOVEDA_URL is unset")
	})

	t.Run("missing credentials", func(t *testing.T) {
		clearBovedaEnv(t)
		t.Setenv("BOVEDA_URL", "https://boveda.example.com")
		_, err := client.NewFromEnv()
		require.Error(t, err, "expected error when no credentials are set")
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
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "ci-1", who.IdentityID)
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
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "static-1", who.IdentityID)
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
	require.NoError(t, err)

	who, err := apiClient.WhoAmI(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "ok-after-retry", who.IdentityID)
	assert.Equal(t, int32(3), attempts.Load())

	attempts.Store(0)
	_, err = apiClient.GetProject(context.Background(), "missing")
	require.True(t, client.IsNotFound(err), "expected IsNotFound, got: %v", err)
	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.True(t, apiErr.IsNotFound())
	assert.Equal(t, "not_found", apiErr.Code)
	assert.Equal(t, "req-404", apiErr.RequestID)
	assert.Equal(t, int32(1), attempts.Load(), "404 must not be retried")

	attempts.Store(0)
	_, err = apiClient.GetProject(context.Background(), "conflict")
	require.True(t, client.IsConflict(err), "expected IsConflict, got: %v", err)
	assert.Equal(t, int32(1), attempts.Load(), "409 must not be retried")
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
	require.NoError(t, err)

	ctx := context.Background()

	// Exact-byte UTF-8 secret with leading/trailing spaces and trailing newlines.
	utf8Secret := []byte("  -----BEGIN KEY-----\nline1\nline2  \n\n")
	writtenUTF8, err := apiClient.PutSecretBytes(ctx, "uzirctl", "prod", "/deploy", "pem_key", utf8Secret, true)
	require.NoError(t, err)
	assert.Equal(t, client.EncodingUTF8, writtenUTF8.Encoding)

	// Exact-byte non-UTF-8 binary payload (must encode as base64).
	binarySecret := []byte{0x00, 0xff, 0xfe, 0x80, 0x10, 0x20, 0x0a}
	writtenBin, err := apiClient.PutSecretBytes(ctx, "uzirctl", "prod", "/deploy", "raw_bin", binarySecret, true)
	require.NoError(t, err)
	assert.Equal(t, client.EncodingBase64, writtenBin.Encoding)
	assert.Equal(t, base64.StdEncoding.EncodeToString(binarySecret), writtenBin.Value)

	// Reading both secrets should trigger exactly ONE ListSecrets call due to folder cache.
	gotUTF8, err := apiClient.GetSecretBytes(ctx, "uzirctl", "prod", "/deploy", "pem_key", 0)
	require.NoError(t, err)
	assert.Equal(t, utf8Secret, gotUTF8)

	gotBin, err := apiClient.GetSecretBytes(ctx, "uzirctl", "prod", "/deploy", "raw_bin", 0)
	require.NoError(t, err)
	assert.Equal(t, binarySecret, gotBin)
	assert.Equal(t, int32(1), listCalls.Load())
	assert.Equal(t, int32(0), getCalls.Load())

	// Missing key should be served from cache as 404 without extra network round-trips.
	_, err = apiClient.GetSecret(ctx, "uzirctl", "prod", "/deploy", "does_not_exist", 0)
	require.True(t, client.IsNotFound(err), "expected IsNotFound for missing key, got %v", err)
	assert.Equal(t, int32(1), listCalls.Load())

	// Explicit version > 0 bypasses latest folder cache and hits GET endpoint directly.
	versioned, err := apiClient.GetSecret(ctx, "uzirctl", "prod", "/deploy", "pem_key", 1)
	require.NoError(t, err)
	assert.Equal(t, 1, versioned.Version)
	assert.Equal(t, int32(1), getCalls.Load())

	// Updating a secret invalidates the folder cache automatically.
	updatedPayload := []byte("updated-value ")
	_, err = apiClient.PutSecretBytes(ctx, "uzirctl", "prod", "/deploy", "pem_key", updatedPayload, false)
	require.NoError(t, err)
	gotUpdated, err := apiClient.GetSecretBytes(ctx, "uzirctl", "prod", "/deploy", "pem_key", 0)
	require.NoError(t, err)
	assert.Equal(t, updatedPayload, gotUpdated)
	assert.Equal(t, int32(2), listCalls.Load())

	// Deleting a secret invalidates the folder cache.
	require.NoError(t, apiClient.DeleteSecret(ctx, "uzirctl", "prod", "/deploy", "raw_bin"))
	_, err = apiClient.GetSecret(ctx, "uzirctl", "prod", "/deploy", "raw_bin", 0)
	require.True(t, client.IsNotFound(err), "expected IsNotFound after delete, got %v", err)
	assert.Equal(t, int32(3), listCalls.Load())

	// Metadata-only item without value must fail RawBytes() when ByteLength > 0.
	metaOnly := client.SecretItem{
		SecretMetadata: client.SecretMetadata{Name: "meta", ByteLength: 10},
	}
	_, err = metaOnly.RawBytes()
	require.Error(t, err, "expected RawBytes error on metadata-only secret")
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
	require.NoError(t, err)

	renewed, err := apiClient.RenewToken(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "renewed-tok", renewed.AccessToken)

	require.NoError(t, apiClient.RevokeToken(context.Background()))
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
	require.NoError(t, err)
	ctx := context.Background()

	folders, err := apiClient.ListFolders(ctx, "p1", "prod", "/", true)
	require.NoError(t, err)
	assert.Len(t, folders.Folders, 1)

	createdFolder, err := apiClient.CreateFolder(ctx, "p1", "prod", "/deploy/sub")
	require.NoError(t, err)
	assert.Equal(t, "/deploy/sub", createdFolder.Path)

	require.NoError(t, apiClient.DeleteFolder(ctx, "p1", "prod", "/deploy/sub", false))

	versions, err := apiClient.ListSecretVersions(ctx, "p1", "prod", "/", "k1", false)
	require.NoError(t, err)
	assert.Equal(t, 2, versions.CurrentVersion)

	rolledBack, err := apiClient.RollbackSecret(ctx, "p1", "prod", "k1", client.RollbackSecretRequest{TargetVersion: 1})
	require.NoError(t, err)
	assert.Equal(t, 3, rolledBack.Version)

	status, err := apiClient.Status(ctx)
	require.NoError(t, err)
	assert.Equal(t, "kek-v1", status.ActiveKEKID)

	projects, err := apiClient.ListProjects(ctx)
	require.NoError(t, err)
	assert.Len(t, projects.Projects, 1)

	createdProject, err := apiClient.CreateProject(ctx, client.CreateProjectRequest{Slug: "p1"})
	require.NoError(t, err)
	assert.Equal(t, "p1", createdProject.Slug)

	fetchedProject, err := apiClient.GetProject(ctx, "p1")
	require.NoError(t, err)
	assert.Equal(t, "p1", fetchedProject.Slug)

	updatedName := "Updated"
	updatedProject, err := apiClient.UpdateProject(ctx, "p1", client.UpdateProjectRequest{DisplayName: &updatedName})
	require.NoError(t, err)
	assert.Equal(t, "Updated", updatedProject.DisplayName)

	createdEnv, err := apiClient.CreateEnvironment(ctx, "p1", client.CreateEnvironmentRequest{Slug: "staging"})
	require.NoError(t, err)
	assert.Equal(t, "staging", createdEnv.Slug)

	require.NoError(t, apiClient.DeleteEnvironment(ctx, "p1", "staging"))
	require.NoError(t, apiClient.DeleteProject(ctx, "p1"))

	identities, err := apiClient.ListIdentities(ctx)
	require.NoError(t, err)
	assert.Len(t, identities.Identities, 1)

	createdIdentity, err := apiClient.CreateIdentity(ctx, client.CreateIdentityRequest{Name: "svc", AuthType: client.AuthTypeUniversal})
	require.NoError(t, err)
	assert.Equal(t, "id-1", createdIdentity.ID)

	fetchedIdentity, err := apiClient.GetIdentity(ctx, "id-1")
	require.NoError(t, err)
	assert.Equal(t, "id-1", fetchedIdentity.ID)

	newIdentityName := "svc-2"
	updatedIdentity, err := apiClient.UpdateIdentity(ctx, "id-1", client.UpdateIdentityRequest{Name: &newIdentityName})
	require.NoError(t, err)
	assert.Equal(t, "svc-2", updatedIdentity.Name)

	minted, err := apiClient.CreateClientSecret(ctx, "id-1", client.CreateClientSecretRequest{Description: "primary"})
	require.NoError(t, err)
	assert.Equal(t, "bvd_cs_secret", minted.ClientSecret)

	require.NoError(t, apiClient.RevokeClientSecret(ctx, "id-1", "sec-1"))
	require.NoError(t, apiClient.RevokeIdentityTokens(ctx, "id-1"))
	require.NoError(t, apiClient.DeleteIdentity(ctx, "id-1"))

	policyCheck, err := apiClient.CheckPolicy(ctx, client.PolicyCheckRequest{
		IdentityID: "id-1", Action: client.ActionRead, Project: "p1", Environment: "prod", Path: "/deploy/key",
	})
	require.NoError(t, err)
	assert.True(t, policyCheck.Allowed)

	oidcSim, err := apiClient.SimulateOIDC(ctx, client.OIDCSimulateRequest{
		IdentityID: "id-1", Claims: map[string]any{"repository": "cafecito-games/uzir"},
	})
	require.NoError(t, err)
	assert.True(t, oidcSim.Allowed)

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
	require.NoError(t, err)
	assert.Len(t, auditResp.Events, 1)
	for _, expectedParam := range []string{"actor=id-1", "project=p1", "action=secret.read", "outcome=allow", "limit=50", "since=2026-05-01T10%3A00%3A00Z", "until=2026-05-01T11%3A00%3A00Z"} {
		assert.Contains(t, seenAuditQuery, expectedParam)
	}

	rekeyResp, err := apiClient.Rekey(ctx, client.RekeyRequest{NewKEK: "deadbeef", NewKEKID: "kek-v2", RewrapAll: true})
	require.NoError(t, err)
	assert.Equal(t, "kek-v2", rekeyResp.ActiveKEKID)

	exported, err := apiClient.ExportBackup(ctx)
	require.NoError(t, err)
	assert.Equal(t, backupBundle, exported)

	restoredStatus, err := apiClient.RestoreBackup(ctx, exported)
	require.NoError(t, err)
	assert.Equal(t, 2, restoredStatus.ProjectCount)
}

func writeJSON(t *testing.T, writer http.ResponseWriter, statusCode int, value any) {
	t.Helper()
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(statusCode)
	assert.NoError(t, json.NewEncoder(writer).Encode(value))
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
	assert.NoError(t, json.NewDecoder(reader).Decode(target))
}

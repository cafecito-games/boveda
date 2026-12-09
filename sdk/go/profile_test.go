// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func clearAllBovedaEnv(t *testing.T) {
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

func writeProfilesFile(t *testing.T, configHome string, payload any) string {
	t.Helper()
	path := filepath.Join(configHome, "boveda", "profiles.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	encoded, err := json.MarshalIndent(payload, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, encoded, 0o600))
	return path
}

func newWhoAmIServer(t *testing.T, expectedBearer, identityID string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/auth/whoami" {
			http.NotFound(writer, request)
			return
		}
		if request.Header.Get("Authorization") != "Bearer "+expectedBearer {
			writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "unexpected bearer token", "")
			return
		}
		writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{
			IdentityID: identityID,
		})
	}))
}

func TestNewFromEnvProfileStoreResolution(t *testing.T) {
	t.Run("default profile with token_file and rotation", func(t *testing.T) {
		clearAllBovedaEnv(t)
		tempDir := t.TempDir()
		tokenPath := filepath.Join(tempDir, "agent-token")
		require.NoError(t, os.WriteFile(tokenPath, []byte("initial-sink-token\n"), 0o600))

		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			switch request.Header.Get("Authorization") {
			case "Bearer initial-sink-token":
				assert.NoError(t, os.WriteFile(tokenPath, []byte("rotated-sink-token\n"), 0o600))
				writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "stale token", "")
			case "Bearer rotated-sink-token":
				writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{IdentityID: "broker-default"})
			default:
				writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad token", "")
			}
		}))
		defer server.Close()

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"profiles": map[string]any{
				"prod": map[string]any{
					"name":       "prod",
					"url":        server.URL,
					"token_file": tokenPath,
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		assert.Equal(t, server.URL, apiClient.BaseURL())

		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "broker-default", who.IdentityID)
	})

	t.Run("default profile with universal auth", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			switch request.URL.Path {
			case "/v1/auth/universal/login":
				var req client.LoginUniversalRequest
				decodeJSON(t, request.Body, &req)
				if req.ClientID != "prof-client" || req.ClientSecret != "prof-secret" {
					writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad universal creds", "")
					return
				}
				writeJSON(t, writer, http.StatusOK, client.TokenResponse{
					AccessToken: "universal-session-tok",
					TokenType:   "Bearer",
					ExpiresAt:   time.Now().Add(15 * time.Minute).UTC(),
				})
			case "/v1/auth/whoami":
				if request.Header.Get("Authorization") != "Bearer universal-session-tok" {
					writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad token", "")
					return
				}
				writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{
					IdentityID: "prof-client",
					AuthType:   client.AuthTypeUniversal,
				})
			default:
				http.NotFound(writer, request)
			}
		}))
		defer server.Close()

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "dev",
			"profiles": map[string]any{
				"dev": map[string]any{
					"name":          "dev",
					"url":           server.URL,
					"client_id":     "prof-client",
					"client_secret": "prof-secret",
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)

		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "prof-client", who.IdentityID)
	})

	t.Run("default profile with static token", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "profile-static-tok", "static-prof")
		defer server.Close()

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "ops",
			"profiles": map[string]any{
				"ops": map[string]any{
					"name":  "ops",
					"url":   server.URL,
					"token": "profile-static-tok",
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)

		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "static-prof", who.IdentityID)
	})

	t.Run("default profile with OIDC identity_id and audience", func(t *testing.T) {
		clearAllBovedaEnv(t)
		var seenAudience string
		githubServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			seenAudience = request.URL.Query().Get("audience")
			writeJSON(t, writer, http.StatusOK, map[string]string{"value": "gh.oidc.jwt"})
		}))
		defer githubServer.Close()

		bovedaServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			switch request.URL.Path {
			case "/v1/auth/oidc/login":
				var req client.LoginOIDCRequest
				decodeJSON(t, request.Body, &req)
				if req.IdentityID != "oidc-prof-id" || req.JWT != "gh.oidc.jwt" {
					writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad oidc", "")
					return
				}
				writeJSON(t, writer, http.StatusOK, client.TokenResponse{AccessToken: "oidc-tok"})
			case "/v1/auth/whoami":
				if request.Header.Get("Authorization") != "Bearer oidc-tok" {
					writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad bearer", "")
					return
				}
				writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{IdentityID: "oidc-prof-id"})
			default:
				http.NotFound(writer, request)
			}
		}))
		defer bovedaServer.Close()

		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", githubServer.URL+"/token")
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req-tok")

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "ci",
			"profiles": map[string]any{
				"ci": map[string]any{
					"name":        "ci",
					"url":         bovedaServer.URL,
					"identity_id": "oidc-prof-id",
					"audience":    "https://aud.from.profile",
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(bovedaServer.Client()))
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "oidc-prof-id", who.IdentityID)
		assert.Equal(t, "https://aud.from.profile", seenAudience)

		// BOVEDA_OIDC_AUDIENCE overrides profile audience.
		t.Setenv("BOVEDA_OIDC_AUDIENCE", "https://aud.from.env")
		apiClientEnvAud, err := client.NewFromEnv(client.WithHTTPClient(bovedaServer.Client()))
		require.NoError(t, err)
		_, err = apiClientEnvAud.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "https://aud.from.env", seenAudience)
	})

	t.Run("falls back to HOME/.config/boveda/profiles.json when XDG_CONFIG_HOME is unset", func(t *testing.T) {
		clearAllBovedaEnv(t)
		fakeHome := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("HOME", fakeHome)

		server := newWhoAmIServer(t, "home-token", "home-id")
		defer server.Close()

		writeProfilesFile(t, filepath.Join(fakeHome, ".config"), map[string]any{
			"default_profile": "home",
			"profiles": map[string]any{
				"home": map[string]any{
					"name":  "home",
					"url":   server.URL,
					"token": "home-token",
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "home-id", who.IdentityID)
	})

	t.Run("BOVEDA_PROFILE overrides default_profile and WithProfile overrides BOVEDA_PROFILE", func(t *testing.T) {
		clearAllBovedaEnv(t)
		defaultServer := newWhoAmIServer(t, "default-tok", "default-id")
		defer defaultServer.Close()
		stagingServer := newWhoAmIServer(t, "staging-tok", "staging-id")
		defer stagingServer.Close()
		prodServer := newWhoAmIServer(t, "prod-tok", "prod-id")
		defer prodServer.Close()

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "default",
			"profiles": map[string]any{
				"default": map[string]any{"name": "default", "url": defaultServer.URL, "token": "default-tok"},
				"staging": map[string]any{"name": "staging", "url": stagingServer.URL, "token": "staging-tok"},
				"prod":    map[string]any{"name": "prod", "url": prodServer.URL, "token": "prod-tok"},
			},
		})

		t.Setenv("BOVEDA_PROFILE", "staging")
		stagingClient, err := client.NewFromEnv(client.WithHTTPClient(stagingServer.Client()))
		require.NoError(t, err)
		who, err := stagingClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "staging-id", who.IdentityID)

		prodClient, err := client.NewFromEnv(
			client.WithProfile("prod"),
			client.WithHTTPClient(prodServer.Client()),
		)
		require.NoError(t, err)
		who, err = prodClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "prod-id", who.IdentityID)
	})
}

func TestNewFromEnvPrecedenceAndPartialOverrides(t *testing.T) {
	t.Run("explicit options override environment and profile", func(t *testing.T) {
		clearAllBovedaEnv(t)
		optionServer := newWhoAmIServer(t, "option-tok", "option-id")
		defer optionServer.Close()

		t.Setenv("BOVEDA_URL", "https://env.invalid.example")
		t.Setenv("BOVEDA_TOKEN", "env-tok")
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"profiles": map[string]any{
				"prod": map[string]any{
					"name":  "prod",
					"url":   "https://profile.invalid.example",
					"token": "profile-tok",
				},
			},
		})

		apiClient, err := client.NewFromEnv(
			client.WithBaseURL(optionServer.URL),
			client.WithToken("option-tok"),
			client.WithHTTPClient(optionServer.Client()),
		)
		require.NoError(t, err)
		assert.Equal(t, optionServer.URL, apiClient.BaseURL())
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "option-id", who.IdentityID)
	})

	t.Run("explicit auth option works with no env or profile credentials and ignores partial env creds", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "explicit-only-tok", "explicit-id")
		defer server.Close()

		t.Setenv("BOVEDA_CLIENT_ID", "half-configured-env-id")

		apiClient, err := client.NewFromEnv(
			client.WithBaseURL(server.URL),
			client.WithToken("explicit-only-tok"),
			client.WithHTTPClient(server.Client()),
		)
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "explicit-id", who.IdentityID)
	})

	t.Run("BOVEDA_URL overrides profile url while credentials come from profile", func(t *testing.T) {
		clearAllBovedaEnv(t)
		overrideServer := newWhoAmIServer(t, "sink-tok", "override-url-id")
		defer overrideServer.Close()

		tokenPath := filepath.Join(t.TempDir(), "token")
		require.NoError(t, os.WriteFile(tokenPath, []byte("sink-tok"), 0o600))

		t.Setenv("BOVEDA_URL", overrideServer.URL)
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"profiles": map[string]any{
				"prod": map[string]any{
					"name":       "prod",
					"url":        "https://unused-profile-url.example",
					"token_file": tokenPath,
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(overrideServer.Client()))
		require.NoError(t, err)
		assert.Equal(t, overrideServer.URL, apiClient.BaseURL())
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "override-url-id", who.IdentityID)
	})

	t.Run("env credentials override profile credentials while url comes from profile", func(t *testing.T) {
		clearAllBovedaEnv(t)
		profileServer := newWhoAmIServer(t, "env-override-tok", "env-cred-id")
		defer profileServer.Close()

		t.Setenv("BOVEDA_TOKEN", "env-override-tok")
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"profiles": map[string]any{
				"prod": map[string]any{
					"name":  "prod",
					"url":   profileServer.URL,
					"token": "stale-profile-tok",
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(profileServer.Client()))
		require.NoError(t, err)
		assert.Equal(t, profileServer.URL, apiClient.BaseURL())
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "env-cred-id", who.IdentityID)
	})

	t.Run("env url and credentials succeed when profile store is missing or malformed", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "ci-tok", "ci-id")
		defer server.Close()

		t.Setenv("BOVEDA_URL", server.URL)
		t.Setenv("BOVEDA_TOKEN", "ci-tok")

		// Missing profiles.json.
		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "ci-id", who.IdentityID)

		// Malformed profiles.json must not break pure-env callers when no profile is requested.
		malformedPath := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "boveda", "profiles.json")
		require.NoError(t, os.MkdirAll(filepath.Dir(malformedPath), 0o700))
		require.NoError(t, os.WriteFile(malformedPath, []byte("{not-json"), 0o600))

		apiClient, err = client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		who, err = apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "ci-id", who.IdentityID)
	})

	t.Run("partial env universal auth fails closed instead of mixing with profile", func(t *testing.T) {
		clearAllBovedaEnv(t)
		t.Setenv("BOVEDA_URL", "https://boveda.example.com")
		t.Setenv("BOVEDA_CLIENT_ID", "env-client-only")

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"profiles": map[string]any{
				"prod": map[string]any{
					"name":          "prod",
					"url":           "https://boveda.example.com",
					"client_id":     "prof-client",
					"client_secret": "prof-secret",
				},
			},
		})

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "BOVEDA_CLIENT_SECRET")
	})

	t.Run("partial env OIDC fails closed instead of falling back to profile", func(t *testing.T) {
		clearAllBovedaEnv(t)
		t.Setenv("BOVEDA_URL", "https://boveda.example.com")
		t.Setenv("BOVEDA_IDENTITY_ID", "env-oidc-only")

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"profiles": map[string]any{
				"prod": map[string]any{
					"name":  "prod",
					"url":   "https://boveda.example.com",
					"token": "prof-tok",
				},
			},
		})

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "BOVEDA_IDENTITY_ID")
	})
}

func TestProfileStoreEdgeCasesAndErrors(t *testing.T) {
	t.Run("explicit BOVEDA_PROFILE missing from existing store errors even when env provides url and token", func(t *testing.T) {
		clearAllBovedaEnv(t)
		t.Setenv("BOVEDA_URL", "https://boveda.example.com")
		t.Setenv("BOVEDA_TOKEN", "tok")
		t.Setenv("BOVEDA_PROFILE", "does-not-exist")

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"profiles": map[string]any{
				"prod": map[string]any{"name": "prod", "url": "https://boveda.example.com", "token": "tok"},
			},
		})

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"does-not-exist"`)
	})

	t.Run("explicit BOVEDA_PROFILE when store file does not exist returns clear error", func(t *testing.T) {
		clearAllBovedaEnv(t)
		t.Setenv("BOVEDA_PROFILE", "missing-store-profile")

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"missing-store-profile"`)
	})

	t.Run("explicit WithProfile missing returns clear error", func(t *testing.T) {
		clearAllBovedaEnv(t)
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"profiles": map[string]any{},
		})

		_, err := client.NewFromEnv(client.WithProfile("ghost"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"ghost"`)
	})

	t.Run("dangling default_profile returns clear error when fallback is needed", func(t *testing.T) {
		clearAllBovedaEnv(t)
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "deleted",
			"profiles":        map[string]any{},
		})

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"deleted"`)
	})

	t.Run("malformed JSON returns parse error when profile fallback is needed", func(t *testing.T) {
		clearAllBovedaEnv(t)
		path := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "boveda", "profiles.json")
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte(`{"default_profile": "prod", "profiles": {`), 0o600))

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "parse profiles file")
	})

	t.Run("unreadable profiles path returns read error", func(t *testing.T) {
		clearAllBovedaEnv(t)
		dirAsFile := filepath.Join(t.TempDir(), "profiles.json")
		require.NoError(t, os.MkdirAll(dirAsFile, 0o700))

		_, err := client.NewFromEnv(client.WithProfileFile(dirAsFile))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "read profiles file")
	})

	t.Run("additive fields from CLI credential vault schema are tolerated", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "broker-tok", "vault-compat")
		defer server.Close()

		tokenPath := filepath.Join(t.TempDir(), "sink-tok")
		require.NoError(t, os.WriteFile(tokenPath, []byte("broker-tok"), 0o600))

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"vault_backend":   "keychain",
			"profiles": map[string]any{
				"prod": map[string]any{
					"name":             "prod",
					"url":              server.URL,
					"token_file":       tokenPath,
					"session_only":     false,
					"token_expires_at": "2027-01-01T00:00:00Z",
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "vault-compat", who.IdentityID)
	})

	t.Run("profile with client_secret stored in CLI vault returns actionable error", func(t *testing.T) {
		clearAllBovedaEnv(t)
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "vaulted",
			"vault_backend":   "keychain",
			"profiles": map[string]any{
				"vaulted": map[string]any{
					"name":                  "vaulted",
					"url":                   "https://boveda.example.com",
					"client_id":             "id-123",
					"client_secret_backend": "keychain",
				},
			},
		})

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"vaulted"`)
		assert.Contains(t, err.Error(), "keychain")
	})

	t.Run("profile with token stored in CLI vault returns actionable error", func(t *testing.T) {
		clearAllBovedaEnv(t)
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "vaulted-tok",
			"profiles": map[string]any{
				"vaulted-tok": map[string]any{
					"name":          "vaulted-tok",
					"url":           "https://boveda.example.com",
					"token_backend": "encrypted-file",
				},
			},
		})

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"vaulted-tok"`)
		assert.Contains(t, err.Error(), "encrypted-file")
	})

	t.Run("profile with partial universal auth fails without leaking secret", func(t *testing.T) {
		clearAllBovedaEnv(t)
		secretValue := "bvd_sec_super_sensitive_value"
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "partial",
			"profiles": map[string]any{
				"partial": map[string]any{
					"name":          "partial",
					"url":           "https://boveda.example.com",
					"client_secret": secretValue,
				},
			},
		})

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "client_id")
		assert.NotContains(t, err.Error(), secretValue)
	})

	t.Run("profile missing url or credentials returns clear error", func(t *testing.T) {
		clearAllBovedaEnv(t)
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "no-url",
			"profiles": map[string]any{
				"no-url": map[string]any{
					"name":  "no-url",
					"token": "tok-1",
				},
				"no-creds": map[string]any{
					"name": "no-creds",
					"url":  "https://boveda.example.com",
				},
			},
		})

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"no-url"`)

		_, err = client.NewFromEnv(client.WithProfile("no-creds"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"no-creds"`)
	})

	t.Run("legacy profile with token_file and universal auth prefers token_file", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "preferred-sink-tok", "sink-wins")
		defer server.Close()

		tokenPath := filepath.Join(t.TempDir(), "sink")
		require.NoError(t, os.WriteFile(tokenPath, []byte("preferred-sink-tok"), 0o600))

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "legacy",
			"profiles": map[string]any{
				"legacy": map[string]any{
					"name":          "legacy",
					"url":           server.URL,
					"token_file":    tokenPath,
					"client_id":     "stale-id",
					"client_secret": "stale-secret",
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "sink-wins", who.IdentityID)
	})
}

func TestNewFromProfileAndNewWithProfile(t *testing.T) {
	t.Run("NewFromProfile ignores BOVEDA_URL and BOVEDA_TOKEN environment variables", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "staging-profile-tok", "staging-direct")
		defer server.Close()

		t.Setenv("BOVEDA_URL", "https://env-must-not-win.example")
		t.Setenv("BOVEDA_TOKEN", "env-must-not-win")
		t.Setenv("BOVEDA_PROFILE", "other")

		customPath := filepath.Join(t.TempDir(), "custom-profiles.json")
		encoded, err := json.Marshal(map[string]any{
			"default_profile": "staging",
			"profiles": map[string]any{
				"staging": map[string]any{
					"name":  "staging",
					"url":   server.URL,
					"token": "staging-profile-tok",
				},
			},
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(customPath, encoded, 0o600))

		// Explicit profile name.
		apiClient, err := client.NewFromProfile(
			"staging",
			client.WithProfileFile(customPath),
			client.WithHTTPClient(server.Client()),
		)
		require.NoError(t, err)
		assert.Equal(t, server.URL, apiClient.BaseURL())
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "staging-direct", who.IdentityID)

		// Empty name uses default_profile.
		defaultClient, err := client.NewFromProfile(
			"",
			client.WithProfileFile(customPath),
			client.WithHTTPClient(server.Client()),
		)
		require.NoError(t, err)
		who, err = defaultClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "staging-direct", who.IdentityID)
	})

	t.Run("NewFromProfile allows explicit option overrides", func(t *testing.T) {
		clearAllBovedaEnv(t)
		overrideServer := newWhoAmIServer(t, "override-tok", "override-direct")
		defer overrideServer.Close()

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"profiles": map[string]any{
				"prod": map[string]any{
					"name":  "prod",
					"url":   "https://unused.example",
					"token": "unused-tok",
				},
			},
		})

		apiClient, err := client.NewFromProfile(
			"prod",
			client.WithBaseURL(overrideServer.URL),
			client.WithToken("override-tok"),
			client.WithHTTPClient(overrideServer.Client()),
		)
		require.NoError(t, err)
		assert.Equal(t, overrideServer.URL, apiClient.BaseURL())
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "override-direct", who.IdentityID)
	})

	t.Run("NewFromProfile errors cleanly when store or default profile missing", func(t *testing.T) {
		clearAllBovedaEnv(t)

		_, err := client.NewFromProfile("")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not exist")

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"profiles": map[string]any{
				"staging": map[string]any{"name": "staging", "url": "https://boveda.example.com", "token": "tok"},
			},
		})

		_, err = client.NewFromProfile("")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no default profile")
	})

	t.Run("New with WithProfile loads credentials and optional URL from profile", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "new-prof-tok", "new-prof-id")
		defer server.Close()

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"profiles": map[string]any{
				"ops": map[string]any{
					"name":  "ops",
					"url":   server.URL,
					"token": "new-prof-tok",
				},
			},
		})

		// Explicit URL with profile credentials.
		apiClient, err := client.New(
			server.URL,
			client.WithProfile("ops"),
			client.WithHTTPClient(server.Client()),
		)
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "new-prof-id", who.IdentityID)

		// Empty URL falls back to profile URL.
		apiClientFromProfURL, err := client.New(
			"",
			client.WithProfile("ops"),
			client.WithHTTPClient(server.Client()),
		)
		require.NoError(t, err)
		assert.Equal(t, server.URL, apiClientFromProfURL.BaseURL())

		// Nonexistent profile fails fast even with explicit token.
		_, err = client.New(server.URL, client.WithProfile("missing"), client.WithToken("tok"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"missing"`)
	})

	t.Run("WithBaseURL overrides baseURL in New and validates scheme", func(t *testing.T) {
		apiClient, err := client.New("https://first.example.com", client.WithBaseURL("https://second.example.com///"))
		require.NoError(t, err)
		assert.Equal(t, "https://second.example.com", apiClient.BaseURL())

		// Empty WithBaseURL is ignored.
		unchanged, err := client.New("https://first.example.com", client.WithBaseURL("   "))
		require.NoError(t, err)
		assert.Equal(t, "https://first.example.com", unchanged.BaseURL())

		// Invalid scheme fails validation.
		_, err = client.New("https://first.example.com", client.WithBaseURL("ftp://bad.example.com"))
		require.Error(t, err)

		// Slash-only WithBaseURL fails validation rather than being silently ignored.
		_, err = client.New("https://first.example.com", client.WithBaseURL("///"))
		require.Error(t, err)
	})

	t.Run("caller options inspect normalized BaseURL in NewFromEnv and New", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "endpoint-override-tok", "endpoint-override-id")
		defer server.Close()

		t.Setenv("BOVEDA_URL", server.URL+"///")
		t.Setenv("BOVEDA_TOKEN", "env-fallback-tok")

		var seenInNewFromEnv string
		endpointAwareOption := func(apiClient *client.Client) {
			seenInNewFromEnv = apiClient.BaseURL()
			if apiClient.BaseURL() == server.URL {
				client.WithToken("endpoint-override-tok")(apiClient)
			}
		}

		apiClient, err := client.NewFromEnv(
			endpointAwareOption,
			client.WithHTTPClient(server.Client()),
		)
		require.NoError(t, err)
		assert.Equal(t, server.URL, seenInNewFromEnv)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "endpoint-override-id", who.IdentityID)

		var seenAfterWithBaseURL string
		overrideClient, err := client.NewFromEnv(
			client.WithBaseURL("https://override.example.com///"),
			func(apiClient *client.Client) {
				seenAfterWithBaseURL = apiClient.BaseURL()
			},
		)
		require.NoError(t, err)
		assert.Equal(t, "https://override.example.com", seenAfterWithBaseURL)
		assert.Equal(t, "https://override.example.com", overrideClient.BaseURL())

		var seenInNew string
		_, err = client.New("https://direct.example.com///", func(apiClient *client.Client) {
			seenInNew = apiClient.BaseURL()
		})
		require.NoError(t, err)
		assert.Equal(t, "https://direct.example.com", seenInNew)
	})

	t.Run("NewFromEnv with WithProfileFile loads default_profile from custom path", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "custom-file-tok", "custom-file-id")
		defer server.Close()

		customPath := filepath.Join(t.TempDir(), "custom.json")
		encoded, err := json.Marshal(map[string]any{
			"default_profile": "custom",
			"profiles": map[string]any{
				"custom": map[string]any{
					"name":  "custom",
					"url":   server.URL,
					"token": "custom-file-tok",
				},
			},
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(customPath, encoded, 0o600))

		apiClient, err := client.NewFromEnv(
			client.WithProfileFile(customPath),
			client.WithHTTPClient(server.Client()),
		)
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "custom-file-id", who.IdentityID)
	})

	t.Run("unset HOME and XDG_CONFIG_HOME behavior", func(t *testing.T) {
		clearAllBovedaEnv(t)
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("HOME", "")

		// Succeeds when env supplies both URL and credentials.
		server := newWhoAmIServer(t, "headless-tok", "headless-id")
		defer server.Close()
		t.Setenv("BOVEDA_URL", server.URL)
		t.Setenv("BOVEDA_TOKEN", "headless-tok")

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "headless-id", who.IdentityID)

		// Fails clearly when URL is missing.
		t.Setenv("BOVEDA_URL", "")
		t.Setenv("BOVEDA_TOKEN", "")
		_, err = client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "BOVEDA_URL")
		assert.Contains(t, err.Error(), "profile store")

		// Fails clearly when credentials are missing.
		t.Setenv("BOVEDA_URL", server.URL)
		_, err = client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no credentials found")
		assert.Contains(t, err.Error(), "profile store")

		// Fails clearly when BOVEDA_PROFILE is explicitly set.
		t.Setenv("BOVEDA_PROFILE", "prod")
		_, err = client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "profile store path")
	})

	t.Run("vaulted profile url still works when env provides credentials", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := newWhoAmIServer(t, "env-override-tok", "vaulted-url-only")
		defer server.Close()

		t.Setenv("BOVEDA_TOKEN", "env-override-tok")
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "vaulted",
			"profiles": map[string]any{
				"vaulted": map[string]any{
					"name":                  "vaulted",
					"url":                   server.URL,
					"client_id":             "id-1",
					"client_secret_backend": "keychain",
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		assert.Equal(t, server.URL, apiClient.BaseURL())
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "vaulted-url-only", who.IdentityID)
	})

	t.Run("profile with invalid url or missing OIDC runtime env fails cleanly", func(t *testing.T) {
		clearAllBovedaEnv(t)
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "bad-url",
			"profiles": map[string]any{
				"bad-url": map[string]any{
					"name":  "bad-url",
					"url":   "ftp://invalid.example.com",
					"token": "tok-1",
				},
				"oidc-no-env": map[string]any{
					"name":        "oidc-no-env",
					"url":         "https://boveda.example.com",
					"identity_id": "id-oidc",
				},
			},
		})

		_, err := client.NewFromEnv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid base URL")

		_, err = client.NewFromEnv(client.WithProfile("oidc-no-env"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "BOVEDA_OIDC_JWT")
	})

	t.Run("profile OIDC identity_id works with preminted BOVEDA_OIDC_JWT", func(t *testing.T) {
		clearAllBovedaEnv(t)
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			switch request.URL.Path {
			case "/v1/auth/oidc/login":
				var req client.LoginOIDCRequest
				decodeJSON(t, request.Body, &req)
				if req.IdentityID != "prof-oidc" || req.JWT != "preminted.prof.jwt" {
					writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad oidc", "")
					return
				}
				writeJSON(t, writer, http.StatusOK, client.TokenResponse{AccessToken: "prof-oidc-tok"})
			case "/v1/auth/whoami":
				if request.Header.Get("Authorization") != "Bearer prof-oidc-tok" {
					writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad bearer", "")
					return
				}
				writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{IdentityID: "prof-oidc"})
			default:
				http.NotFound(writer, request)
			}
		}))
		defer server.Close()

		t.Setenv("BOVEDA_OIDC_JWT", "preminted.prof.jwt")
		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "ci",
			"profiles": map[string]any{
				"ci": map[string]any{
					"name":        "ci",
					"url":         server.URL,
					"identity_id": "prof-oidc",
				},
			},
		})

		apiClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		who, err := apiClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "prof-oidc", who.IdentityID)
	})

	t.Run("all environment auth modes override default profile credentials", func(t *testing.T) {
		clearAllBovedaEnv(t)
		envTokenPath := filepath.Join(t.TempDir(), "env-sink")
		require.NoError(t, os.WriteFile(envTokenPath, []byte("env-sink-tok"), 0o600))

		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			switch request.URL.Path {
			case "/v1/auth/universal/login":
				var req client.LoginUniversalRequest
				decodeJSON(t, request.Body, &req)
				if req.ClientID == "env-cid" && req.ClientSecret == "env-csec" {
					writeJSON(t, writer, http.StatusOK, client.TokenResponse{AccessToken: "env-univ-tok"})
					return
				}
				writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "bad universal", "")
			case "/v1/auth/whoami":
				switch request.Header.Get("Authorization") {
				case "Bearer env-sink-tok":
					writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{IdentityID: "from-env-token-file"})
				case "Bearer env-univ-tok":
					writeJSON(t, writer, http.StatusOK, client.WhoAmIResponse{IdentityID: "from-env-universal"})
				default:
					writeErrorJSON(t, writer, http.StatusUnauthorized, "unauthorized", "profile should not win", "")
				}
			default:
				http.NotFound(writer, request)
			}
		}))
		defer server.Close()

		writeProfilesFile(t, os.Getenv("XDG_CONFIG_HOME"), map[string]any{
			"default_profile": "prod",
			"profiles": map[string]any{
				"prod": map[string]any{
					"name":  "prod",
					"url":   server.URL,
					"token": "stale-profile-token",
				},
			},
		})

		// BOVEDA_TOKEN_FILE beats profile token while keeping profile URL.
		t.Setenv("BOVEDA_TOKEN_FILE", envTokenPath)
		tokenFileClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		who, err := tokenFileClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "from-env-token-file", who.IdentityID)

		// BOVEDA_CLIENT_ID + BOVEDA_CLIENT_SECRET beats profile token while keeping profile URL.
		t.Setenv("BOVEDA_TOKEN_FILE", "")
		t.Setenv("BOVEDA_CLIENT_ID", "env-cid")
		t.Setenv("BOVEDA_CLIENT_SECRET", "env-csec")
		univClient, err := client.NewFromEnv(client.WithHTTPClient(server.Client()))
		require.NoError(t, err)
		who, err = univClient.WhoAmI(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "from-env-universal", who.IdentityID)
	})
}

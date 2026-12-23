// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/server"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

type rateLimitedHarness struct {
	*testHarness
	universalLogins *atomic.Int64
}

func newRateLimitedHarness(t *testing.T, authRateLimitPerMin int, tokenTTL time.Duration) *rateLimitedHarness {
	t.Helper()

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, key := range []string{
		envBovedaURL,
		envBovedaToken,
		envBovedaTokenFile,
		envBovedaProfile,
		envBovedaClientID,
		envBovedaClientSecret,
		envBovedaIdentityID,
		envBovedaOIDCIdentityID,
		envBovedaOIDCAudience,
		envBovedaOIDCJWT,
	} {
		t.Setenv(key, "")
	}
	isolateVaultEnv(t)

	kekBytes, err := crypto.GenerateKey()
	require.NoError(t, err, "generate test KEK")
	bootstrapToken := "bvd_adm_test_ratelimit_bootstrap_1234567890"

	if tokenTTL <= 0 {
		tokenTTL = 15 * time.Minute
	}
	maxTTL := max(tokenTTL*4, 2*time.Hour)

	cfg := config.Config{
		Server: config.ServerConfig{
			WorkloadListen:       "127.0.0.1:0",
			AdminListen:          "127.0.0.1:0",
			PublicURL:            "https://boveda.test.local",
			AllowAdminOnWorkload: false,
			RateLimitPerMin:      10000,
			AdminRateLimitPerMin: 600,
			AuthRateLimitPerMin:  authRateLimitPerMin,
			DefaultVersionLimit:  25,
		},
		Storage: config.StorageConfig{
			Driver: "memory",
			Prefix: "cli-cache-test",
			KEK:    hex.EncodeToString(kekBytes),
			KEKID:  "kek-v1",
		},
		Auth: config.AuthConfig{
			BootstrapAdminToken: bootstrapToken,
			DefaultTokenTTL:     tokenTTL,
			DefaultMaxTTL:       maxTTL,
		},
		Audit: config.AuditConfig{
			RingSize:       500,
			FlushInterval:  time.Hour,
			FlushBatchSize: 500,
		},
	}

	store := storage.NewMemoryStore("cli-cache-test")
	vaultEngine, err := vault.Open(context.Background(), vault.Options{
		Config:  cfg,
		Store:   store,
		Version: "test-v1",
	})
	require.NoError(t, err, "open vault")
	t.Cleanup(func() {
		_ = vaultEngine.Close(context.Background())
	})

	srv, err := server.New(vaultEngine, cfg, nil)
	require.NoError(t, err, "create server")

	var loginCount atomic.Int64
	wrapCounting := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.Method == http.MethodPost && request.URL.Path == "/v1/auth/universal/login" {
				loginCount.Add(1)
			}
			next.ServeHTTP(writer, request)
		})
	}

	adminServer := httptest.NewServer(wrapCounting(srv.AdminHandler()))
	workloadServer := httptest.NewServer(wrapCounting(srv.WorkloadHandler()))
	t.Cleanup(func() {
		workloadServer.Close()
		adminServer.Close()
	})

	return &rateLimitedHarness{
		testHarness: &testHarness{
			t:              t,
			adminURL:       adminServer.URL,
			workloadURL:    workloadServer.URL,
			bootstrapToken: bootstrapToken,
			vaultEngine:    vaultEngine,
		},
		universalLogins: &loginCount,
	}
}

func provisionUniversalIdentity(t *testing.T, harness *testHarness, id string, isAdmin bool, allowRules ...string) client.CreateClientSecretResponse {
	t.Helper()
	args := []string{
		"identity", "create", id,
		"--id", id,
		"--auth-type", "universal",
		"--network", "any",
	}
	if isAdmin {
		args = append(args, "--admin")
	}
	for _, rule := range allowRules {
		args = append(args, "--allow", rule)
	}
	args = append(args, "--json")
	harness.mustAdmin("", args...)

	secretOut := harness.mustAdmin("", "identity", "secret", "create", id, "--description", "test secret", "--expires-in", "24h", "--stdout", "--json")
	var minted client.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal([]byte(secretOut), &minted))
	return minted
}

func TestUniversalAuthSessionCacheAvoidsRateLimitLoop(t *testing.T) {
	harness := newRateLimitedHarness(t, 10, 15*time.Minute)

	harness.mustAdmin("", "project", "create", "infra", "--env", "prod", "--json")
	adminCreds := provisionUniversalIdentity(t, harness.testHarness, "cli-admin", true)
	provisionUniversalIdentity(t, harness.testHarness, "ci-target", false, "infra:prod:/deploy/**=list,read")

	code, _, stderr := harness.run(
		"",
		"auth", "profile", "set", "admin-ops",
		"--url", harness.adminURL,
		"--client-id", adminCreds.ClientID,
		"--client-secret", adminCreds.ClientSecret,
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Run 15 sequential CLI invocations against auth_rate_limit_per_min=10.
	// With session token caching, only the first command logs in; all 15 succeed.
	for iteration := range 15 {
		code, stdout, stderr := harness.run(
			"",
			"identity", "policy", "check", "ci-target",
			"--action", "read",
			"--project", "infra",
			"--env", "prod",
			"--path", "/ca/root_key",
			"--listener", "workload",
			"--json",
		)
		require.Equal(t, exitCodeOK, code, "iteration %d failed\nstdout:\n%s\nstderr:\n%s", iteration+1, stdout, stderr)
		assert.Empty(t, stderr, "iteration %d unexpected stderr", iteration+1)

		var verdict client.PolicyCheckResponse
		require.NoError(t, json.Unmarshal([]byte(stdout), &verdict), "iteration %d stdout:\n%s", iteration+1, stdout)
		assert.False(t, verdict.Allowed)
		assert.Contains(t, verdict.Reason, "default deny")
	}

	assert.Equal(t, int64(1), harness.universalLogins.Load(), "expected exactly 1 Universal Auth login across 15 invocations")

	// Verify sibling cache file permissions, directory permissions, and secret safety.
	cachePath, err := userConfigPath(tokenCacheFilename)
	require.NoError(t, err)
	profilesPath, err := userConfigPath("profiles.json")
	require.NoError(t, err)
	assert.Equal(t, filepath.Dir(profilesPath), filepath.Dir(cachePath))

	fileInfo, err := os.Stat(cachePath)
	require.NoError(t, err)
	dirInfo, err := os.Stat(filepath.Dir(cachePath))
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm(), "token cache file must be 0600")
		assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm(), "config directory must be 0700")
	}

	rawCache, err := os.ReadFile(cachePath)
	require.NoError(t, err)
	assert.NotContains(t, string(rawCache), adminCreds.ClientSecret, "token cache must never persist client secrets")
}

func TestUniversalAuthSessionCacheRefreshesNearExpiry(t *testing.T) {
	harness := newRateLimitedHarness(t, 10, 15*time.Minute)
	creds := provisionUniversalIdentity(t, harness.testHarness, "expiry-user", true)

	code, _, stderr := harness.run(
		"",
		"auth", "profile", "set", "expiry",
		"--url", harness.adminURL,
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// First invocation mints and caches token.
	code, stdout, stderr := harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"expiry-user"`)
	require.Equal(t, int64(1), harness.universalLogins.Load())

	// Rewrite the cached entry's expires_at to be inside the safety skew window (10s from now).
	cachePath, err := userConfigPath(tokenCacheFilename)
	require.NoError(t, err)
	store, err := loadTokenCache(cachePath)
	require.NoError(t, err)
	require.Len(t, store.Entries, 1)

	var cacheKey string
	var firstToken string
	for key, entry := range store.Entries {
		cacheKey = key
		firstToken = entry.AccessToken
		entry.ExpiresAt = time.Now().UTC().Add(10 * time.Second)
		store.Entries[key] = entry
	}
	require.NoError(t, saveTokenCache(cachePath, store))

	// Next invocation must detect near-expiry and perform a fresh login.
	code, stdout, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"expiry-user"`)
	assert.Equal(t, int64(2), harness.universalLogins.Load(), "near-expiry token must trigger refresh login")

	// Cache should now hold the newly minted token.
	refreshedStore, err := loadTokenCache(cachePath)
	require.NoError(t, err)
	refreshedEntry, ok := refreshedStore.Entries[cacheKey]
	require.True(t, ok)
	assert.NotEqual(t, firstToken, refreshedEntry.AccessToken)
	assert.True(t, refreshedEntry.ExpiresAt.After(time.Now().UTC().Add(5*time.Minute)))
}

func TestUniversalAuthSessionCacheInvalidatesAndRetriesOn401(t *testing.T) {
	harness := newRateLimitedHarness(t, 10, 15*time.Minute)
	creds := provisionUniversalIdentity(t, harness.testHarness, "retry-user", true)

	code, _, stderr := harness.run(
		"",
		"auth", "profile", "set", "retry",
		"--url", harness.adminURL,
		"--client-id", creds.ClientID,
		"--client-secret", creds.ClientSecret,
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Warm the cache.
	code, _, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	require.Equal(t, int64(1), harness.universalLogins.Load())

	cachePath, err := userConfigPath(tokenCacheFilename)
	require.NoError(t, err)
	initialStore, err := loadTokenCache(cachePath)
	require.NoError(t, err)
	require.Len(t, initialStore.Entries, 1)
	var firstToken string
	for _, entry := range initialStore.Entries {
		firstToken = entry.AccessToken
	}

	// Revoke firstToken directly on the server (simulating external revocation while cache still holds it).
	code, _, stderr = harness.run("", "--url", harness.adminURL, "--token", firstToken, "auth", "revoke", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Next CLI invocation hits 401 with cached token, invalidates cache, logs in once, and succeeds.
	code, stdout, stderr := harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	assert.Empty(t, stderr)
	assert.Contains(t, stdout, `"retry-user"`)
	assert.Equal(t, int64(2), harness.universalLogins.Load(), "expected single fresh re-login on 401")

	updatedStore, err := loadTokenCache(cachePath)
	require.NoError(t, err)
	require.Len(t, updatedStore.Entries, 1)
	var secondToken string
	for _, entry := range updatedStore.Entries {
		secondToken = entry.AccessToken
		assert.NotEqual(t, firstToken, secondToken)
	}

	// Subsequent invocation reuses the refreshed token without another login.
	code, _, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Equal(t, int64(2), harness.universalLogins.Load())

	// If both the cached token is revoked and the identity is disabled, the stale token must be evicted on 401 failure.
	code, _, stderr = harness.run("", "--url", harness.adminURL, "--token", secondToken, "auth", "revoke", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	harness.mustAdmin("", "identity", "update", "retry-user", "--disabled=true", "--json")

	code, stdout, stderr = harness.run("", "auth", "whoami", "--json")
	assert.Equal(t, exitCodeAuth, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	assert.Empty(t, stdout)
	assert.Equal(t, int64(3), harness.universalLogins.Load())

	afterFailureStore, err := loadTokenCache(cachePath)
	require.NoError(t, err)
	assert.Empty(t, afterFailureStore.Entries, "revoked cached token must be evicted when re-login fails")
}

func TestUniversalAuthSessionCacheIsolationAndBypass(t *testing.T) {
	harness := newRateLimitedHarness(t, 20, 15*time.Minute)
	credsA := provisionUniversalIdentity(t, harness.testHarness, "user-a", true)
	credsB := provisionUniversalIdentity(t, harness.testHarness, "user-b", true)

	// Explicit --token and --token-file must never create or write token-cache.json.
	cachePath, err := userConfigPath(tokenCacheFilename)
	require.NoError(t, err)

	code, stdout, stderr := harness.run("", "--url", harness.adminURL, "--token", harness.bootstrapToken, "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"bootstrap-admin"`)
	_, statErr := os.Stat(cachePath)
	require.ErrorIs(t, statErr, os.ErrNotExist, "explicit --token must not write session cache")

	tokenFile := filepath.Join(t.TempDir(), "sink.token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(harness.bootstrapToken+"\n"), 0o600))
	code, _, stderr = harness.run("", "--url", harness.adminURL, "--token-file", tokenFile, "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	_, statErr = os.Stat(cachePath)
	require.ErrorIs(t, statErr, os.ErrNotExist, "explicit --token-file must not write session cache")

	// Explicit `auth login --universal` must always perform a fresh login and not populate cache.
	code, rawTok, stderr := harness.run(
		"",
		"--url", harness.adminURL,
		"auth", "login", "--universal",
		"--client-id", credsA.ClientID,
		"--client-secret", credsA.ClientSecret,
		"--raw",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.True(t, strings.HasPrefix(strings.TrimSpace(rawTok), "bvd_tok_"))
	_, statErr = os.Stat(cachePath)
	require.ErrorIs(t, statErr, os.ErrNotExist, "explicit auth login must not write session cache")
	require.Equal(t, int64(1), harness.universalLogins.Load())

	// Configure two profiles for user-a and user-b.
	code, _, stderr = harness.run("", "auth", "profile", "set", "prof-a",
		"--url", harness.adminURL, "--client-id", credsA.ClientID, "--client-secret", credsA.ClientSecret, "--default")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	code, _, stderr = harness.run("", "auth", "profile", "set", "prof-b",
		"--url", harness.adminURL, "--client-id", credsB.ClientID, "--client-secret", credsB.ClientSecret)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Switching profiles returns the right identity and caches separately.
	code, stdout, stderr = harness.run("", "--profile", "prof-a", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"user-a"`)
	assert.Equal(t, int64(2), harness.universalLogins.Load())

	code, stdout, stderr = harness.run("", "--profile", "prof-b", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"user-b"`)
	assert.Equal(t, int64(3), harness.universalLogins.Load())

	// Re-running both reuses cached tokens with zero additional logins.
	code, stdout, stderr = harness.run("", "--profile", "prof-a", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"user-a"`)
	code, stdout, stderr = harness.run("", "--profile", "prof-b", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"user-b"`)
	assert.Equal(t, int64(3), harness.universalLogins.Load())

	// Overriding --url to workload listener must NOT reuse admin listener's token.
	code, stdout, stderr = harness.run("", "--profile", "prof-a", "--url", harness.workloadURL, "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	var workloadWhoAmI client.WhoAmIResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &workloadWhoAmI))
	assert.Equal(t, "user-a", workloadWhoAmI.IdentityID)
	assert.Equal(t, client.ListenerWorkload, workloadWhoAmI.Listener)
	assert.Equal(t, int64(4), harness.universalLogins.Load())

	// Overriding via BOVEDA_CLIENT_ID / BOVEDA_CLIENT_SECRET env vars must isolate from default profile prof-a.
	t.Setenv(envBovedaClientID, credsB.ClientID)
	t.Setenv(envBovedaClientSecret, credsB.ClientSecret)
	code, stdout, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"user-b"`)
	assert.Equal(t, int64(5), harness.universalLogins.Load())
	// Second env invocation reuses its own cached token.
	code, stdout, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"user-b"`)
	assert.Equal(t, int64(5), harness.universalLogins.Load())
	t.Setenv(envBovedaClientID, "")
	t.Setenv(envBovedaClientSecret, "")

	// Rotating the client secret on prof-a must NOT reuse the old secret's cached token.
	rotatedOut := harness.mustAdmin("", "identity", "secret", "create", "user-a", "--description", "rotated", "--expires-in", "24h", "--stdout", "--json")
	var rotatedCreds client.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal([]byte(rotatedOut), &rotatedCreds))

	code, _, stderr = harness.run("", "auth", "profile", "set", "prof-a", "--client-secret", rotatedCreds.ClientSecret)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	code, stdout, stderr = harness.run("", "--profile", "prof-a", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `"user-a"`)
	assert.Equal(t, int64(6), harness.universalLogins.Load(), "rotated client secret must trigger a fresh login")
}

func TestUniversalAuthSessionCacheClearedOnRevokeAndProfileRemove(t *testing.T) {
	harness := newRateLimitedHarness(t, 20, 15*time.Minute)
	credsA := provisionUniversalIdentity(t, harness.testHarness, "revoke-a", true)
	credsB := provisionUniversalIdentity(t, harness.testHarness, "revoke-b", true)

	code, _, stderr := harness.run("", "auth", "profile", "set", "prof-a",
		"--url", harness.adminURL, "--client-id", credsA.ClientID, "--client-secret", credsA.ClientSecret, "--default")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	code, _, stderr = harness.run("", "auth", "profile", "set", "prof-b",
		"--url", harness.adminURL, "--client-id", credsB.ClientID, "--client-secret", credsB.ClientSecret)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Populate cache for both profiles.
	code, _, stderr = harness.run("", "--profile", "prof-a", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	code, _, stderr = harness.run("", "--profile", "prof-b", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	require.Equal(t, int64(2), harness.universalLogins.Load())

	cachePath, err := userConfigPath(tokenCacheFilename)
	require.NoError(t, err)
	store, err := loadTokenCache(cachePath)
	require.NoError(t, err)
	require.Len(t, store.Entries, 2)

	// `auth revoke` revokes the cached token on the server AND deletes prof-a's cached entry.
	code, _, stderr = harness.run("", "--profile", "prof-a", "auth", "revoke", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Equal(t, int64(2), harness.universalLogins.Load(), "auth revoke should revoke the cached token without re-logging in")

	store, err = loadTokenCache(cachePath)
	require.NoError(t, err)
	assert.Len(t, store.Entries, 1, "auth revoke must clear prof-a's cached entry while leaving prof-b intact")
	for _, entry := range store.Entries {
		assert.Equal(t, "prof-b", entry.Profile)
	}

	// `auth profile remove prof-b` clears prof-b's cached entry too.
	code, _, stderr = harness.run("", "auth", "profile", "remove", "prof-b", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	store, err = loadTokenCache(cachePath)
	require.NoError(t, err)
	assert.Empty(t, store.Entries, "profile remove must clear cached entries for the removed profile")
}

func TestUniversalAuthSessionCacheRecoversFromCorruptFileAndConcurrentWrites(t *testing.T) {
	harness := newRateLimitedHarness(t, 20, 15*time.Minute)
	creds := provisionUniversalIdentity(t, harness.testHarness, "resilient-user", true)

	code, _, stderr := harness.run("", "auth", "profile", "set", "resilient",
		"--url", harness.adminURL, "--client-id", creds.ClientID, "--client-secret", creds.ClientSecret, "--default")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	cachePath, err := userConfigPath(tokenCacheFilename)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cachePath, []byte("{corrupt json"), 0o600))

	// Corrupt cache must not fail CLI commands; it logs in fresh and rewrites valid JSON.
	code, stdout, stderr := harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	assert.Contains(t, stdout, `"resilient-user"`)

	store, err := loadTokenCache(cachePath)
	require.NoError(t, err)
	assert.Len(t, store.Entries, 1)

	// Concurrent atomic writes must leave a valid JSON cache file with 0600 permissions.
	var waitGroup sync.WaitGroup
	now := time.Now().UTC()
	for worker := range 8 {
		waitGroup.Add(1)
		go func(id int) {
			defer waitGroup.Done()
			key := tokenCacheKey(harness.adminURL, fmt.Sprintf("prof-%d", id), "cid", "csec")
			_ = putCachedToken(cachePath, key, cachedTokenEntry{
				AccessToken: fmt.Sprintf("bvd_tok_worker_%d", id),
				ExpiresAt:   now.Add(15 * time.Minute),
				Profile:     fmt.Sprintf("prof-%d", id),
				UpdatedAt:   now,
			}, now)
		}(worker)
	}
	waitGroup.Wait()

	finalStore, err := loadTokenCache(cachePath)
	require.NoError(t, err, "token cache must remain valid JSON after concurrent atomic writes")
	assert.NotEmpty(t, finalStore.Entries)
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(cachePath)
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

func TestJSONErrorOutputOnRateLimit429(t *testing.T) {
	rateLimitServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Retry-After", "60")
		writer.Header().Set("X-Request-Id", "req_test_rate_limit_429")
		writer.WriteHeader(http.StatusTooManyRequests)
		_, _ = writer.Write([]byte(`{"error":"rate limit exceeded","code":"rate_limited","request_id":"req_test_rate_limit_429"}`))
	}))
	defer rateLimitServer.Close()

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, key := range []string{
		envBovedaURL,
		envBovedaToken,
		envBovedaTokenFile,
		envBovedaProfile,
		envBovedaClientID,
		envBovedaClientSecret,
		envBovedaIdentityID,
		envBovedaOIDCIdentityID,
		envBovedaOIDCAudience,
		envBovedaOIDCJWT,
	} {
		t.Setenv(key, "")
	}
	isolateVaultEnv(t)

	var stdout, stderr bytes.Buffer
	code := runCLI(
		context.Background(),
		[]string{
			"--url", rateLimitServer.URL,
			"--token", "bvd_tok_dummy",
			"identity", "policy", "check", "ci-target",
			"--action", "read",
			"--project", "infra",
			"--env", "prod",
			"--path", "/ca/key",
			"--json",
		},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)

	assert.Equal(t, exitCodeFailure, code)
	assert.Empty(t, stdout.String(), "failed --json command must keep stdout empty so callers never mistake errors for a verdict")

	var jsonErr cliJSONError
	require.NoError(t, json.Unmarshal(stderr.Bytes(), &jsonErr), "expected structured JSON error on stderr, got:\n%s", stderr.String())
	assert.Equal(t, http.StatusTooManyRequests, jsonErr.Status)
	assert.Equal(t, "rate_limited", jsonErr.Code)
	assert.Equal(t, "req_test_rate_limit_429", jsonErr.RequestID)
	assert.Equal(t, exitCodeFailure, jsonErr.ExitCode)
	assert.Contains(t, jsonErr.Error, "429")
	assert.Contains(t, jsonErr.Error, "rate limit exceeded")
}

func TestHelpAndDescribeDocumentTokenCacheAndJSONErrors(t *testing.T) {
	harness := newTestHarness(t)

	code, rootHelp, stderr := harness.run("", "--help")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, rootHelp, "token-cache.json")
	assert.Contains(t, rootHelp, "HTTP 401")

	code, authHelp, stderr := harness.run("", "auth", "--help")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, authHelp, "token-cache.json")
	assert.Contains(t, authHelp, "--token-file")

	code, describeOut, stderr := harness.run("", "describe", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	var schema describeSchema
	require.NoError(t, json.Unmarshal([]byte(describeOut), &schema))
	var jsonFlagUsage string
	for _, flag := range schema.GlobalFlags {
		if flag.Name == "json" {
			jsonFlagUsage = flag.Usage
			break
		}
	}
	assert.Contains(t, jsonFlagUsage, "JSON errors on stderr")
}

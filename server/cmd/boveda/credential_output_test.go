// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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
	"github.com/cafecito-games/boveda/server/internal/credstore"
)

type leakingFailureBackend struct {
	name credstore.BackendName
}

func (b *leakingFailureBackend) Name() credstore.BackendName { return b.name }
func (b *leakingFailureBackend) Description() string         { return "failing backend that echoes secrets" }
func (b *leakingFailureBackend) Available(context.Context) (bool, string) {
	return true, "available"
}
func (b *leakingFailureBackend) Get(context.Context, string) (string, error) {
	return "", credstore.ErrNotFound
}
func (b *leakingFailureBackend) Set(_ context.Context, account, secret string) error {
	return fmt.Errorf("%w: backend rejected secret %s for %s", credstore.ErrLocked, secret, account)
}
func (b *leakingFailureBackend) Delete(context.Context, string) error {
	return credstore.ErrNotFound
}

func newPrivateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Chmod(dir, 0o700))
	}
	return dir
}

func runCLIWithAppConfig(t *testing.T, configure func(*cliApp), args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := newCLIApp(strings.NewReader(""), &stdout, &stderr)
	if configure != nil {
		configure(app)
	}
	code := app.execute(t.Context(), args)
	return code, stdout.String(), stderr.String()
}

func TestProtectedDestinationsEndToEndAllThreeCommands(t *testing.T) {
	harness := newTestHarness(t)
	harness.mustAdmin("", "project", "create", "app", "--env", "dev", "--json")

	t.Run("identity provision --out-file then auth enroll and whoami", func(t *testing.T) {
		privateDir := newPrivateTempDir(t)
		outPath := filepath.Join(privateDir, "workstation.enrollment.json")

		code, stdout, stderr := harness.runAdmin(
			"",
			"identity", "provision", "workstation-file",
			"--id", "workstation-file",
			"--public-url", harness.adminURL,
			"--secret-ttl", "24h",
			"--allow", "app:dev:/**=list,read",
			"--out-file", outPath,
			"--json",
		)
		require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Empty(t, stderr)

		var receipt credentialReceipt
		require.NoError(t, json.Unmarshal([]byte(stdout), &receipt))
		assert.True(t, receipt.CredentialSaved)
		assert.Equal(t, credentialDestinationFile, receipt.DestinationKind)
		assert.Equal(t, outPath, receipt.Path)
		assert.Equal(t, harness.adminURL, receipt.URL)
		assert.Equal(t, "workstation-file", receipt.IdentityID)
		assert.NotEmpty(t, receipt.SecretID)
		assert.NotNil(t, receipt.ExpiresAt)

		rawFile, err := os.ReadFile(outPath)
		require.NoError(t, err)
		var payload enrollmentPayload
		require.NoError(t, json.Unmarshal(rawFile, &payload))
		assert.Equal(t, 1, payload.Version)
		assert.Equal(t, "workstation-file", payload.IdentityID)
		assert.True(t, strings.HasPrefix(payload.ClientSecret, "bvd_sec_"))
		assert.NotContains(t, stdout, payload.ClientSecret)
		assert.NotContains(t, stderr, payload.ClientSecret)
		if runtime.GOOS != "windows" {
			info, statErr := os.Stat(outPath)
			require.NoError(t, statErr)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}

		// Enroll from the protected file and verify via whoami.
		code, enrollOut, enrollErr := harness.run("", "auth", "enroll", "--from-file", outPath, "--name", "enrolled-ws", "--json")
		require.Equal(t, exitCodeOK, code, "stderr=%s", enrollErr)
		assert.NotContains(t, enrollOut, payload.ClientSecret)

		code, whoamiOut, whoamiErr := harness.run("", "--profile", "enrolled-ws", "auth", "whoami", "--json")
		require.Equal(t, exitCodeOK, code, "stderr=%s", whoamiErr)
		var caller client.WhoAmIResponse
		require.NoError(t, json.Unmarshal([]byte(whoamiOut), &caller))
		assert.Equal(t, "workstation-file", caller.IdentityID)
		assert.Equal(t, client.ListenerAdmin, caller.Listener)
	})

	t.Run("identity provision --save-profile binds intended device URL and verifies via whoami", func(t *testing.T) {
		code, stdout, stderr := harness.runAdmin(
			"",
			"identity", "provision", "device-prof",
			"--id", "device-prof",
			"--network", "any",
			"--public-url", harness.workloadURL,
			"--secret-ttl", "12h",
			"--save-profile", "device-profile",
			"--json",
		)
		require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Empty(t, stderr)
		assert.NotContains(t, stdout, "bvd_sec_")

		var receipt credentialReceipt
		require.NoError(t, json.Unmarshal([]byte(stdout), &receipt))
		assert.True(t, receipt.CredentialSaved)
		assert.Equal(t, credentialDestinationProfile, receipt.DestinationKind)
		assert.Equal(t, "device-profile", receipt.Profile)
		assert.Equal(t, string(credstore.BackendFile), receipt.VaultBackend)
		assert.Equal(t, harness.workloadURL, receipt.URL)
		assert.Equal(t, "device-prof", receipt.IdentityID)
		assert.NotEmpty(t, receipt.SecretID)
		assert.NotNil(t, receipt.ExpiresAt)

		store, err := loadProfileStore()
		require.NoError(t, err)
		entry, exists := store.Profiles["device-profile"]
		require.True(t, exists)
		assert.Equal(t, harness.workloadURL, entry.URL, "provision --save-profile must bind intended device URL")
		assert.Empty(t, entry.ClientSecret, "client secret must be stored in credential vault, not plaintext")
		assert.Equal(t, string(credstore.BackendFile), entry.ClientSecretBackend)

		code, whoamiOut, whoamiErr := harness.run("", "--profile", "device-profile", "auth", "whoami", "--json")
		require.Equal(t, exitCodeOK, code, "stderr=%s", whoamiErr)
		var caller client.WhoAmIResponse
		require.NoError(t, json.Unmarshal([]byte(whoamiOut), &caller))
		assert.Equal(t, "device-prof", caller.IdentityID)
		assert.Equal(t, client.ListenerWorkload, caller.Listener)
	})

	t.Run("identity secret create --out-file and --save-profile", func(t *testing.T) {
		harness.mustAdmin("", "identity", "create", "svc-mint", "--id", "svc-mint", "--auth-type", "universal", "--network", "any", "--json")

		// 1. --out-file
		mintPath := filepath.Join(newPrivateTempDir(t), "svc-mint.json")
		code, stdout, stderr := harness.runAdmin(
			"",
			"identity", "secret", "create", "svc-mint",
			"--description", "mint to file",
			"--expires-in", "24h",
			"--out-file", mintPath,
			"--json",
		)
		require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Empty(t, stderr)
		assert.NotContains(t, stdout, "bvd_sec_")

		var receipt credentialReceipt
		require.NoError(t, json.Unmarshal([]byte(stdout), &receipt))
		assert.True(t, receipt.CredentialSaved)
		assert.Equal(t, credentialDestinationFile, receipt.DestinationKind)
		assert.Equal(t, mintPath, receipt.Path)
		assert.Equal(t, "svc-mint", receipt.IdentityID)
		assert.NotEmpty(t, receipt.SecretID)
		assert.NotNil(t, receipt.ExpiresAt)

		rawMint, err := os.ReadFile(mintPath)
		require.NoError(t, err)
		var minted client.CreateClientSecretResponse
		require.NoError(t, json.Unmarshal(rawMint, &minted))
		assert.Equal(t, receipt.SecretID, minted.SecretID)
		assert.Equal(t, "svc-mint", minted.ClientID)
		assert.True(t, strings.HasPrefix(minted.ClientSecret, "bvd_sec_"))
		assert.NotContains(t, stdout, minted.ClientSecret)
		if runtime.GOOS != "windows" {
			info, statErr := os.Stat(mintPath)
			require.NoError(t, statErr)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}

		// 2. --save-profile (text receipt)
		code, textOut, textErr := harness.runAdmin(
			"",
			"identity", "secret", "create", "svc-mint",
			"--description", "mint to profile",
			"--expires-in", "24h",
			"--save-profile", "svc-mint-prof",
		)
		require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", textOut, textErr)
		assert.Empty(t, textErr)
		assert.Contains(t, textOut, "Credential saved to profile: svc-mint-prof")
		assert.NotContains(t, textOut, "bvd_sec_")

		store, err := loadProfileStore()
		require.NoError(t, err)
		assert.Equal(t, harness.adminURL, store.Profiles["svc-mint-prof"].URL)

		code, whoamiOut, whoamiErr := harness.run("", "--profile", "svc-mint-prof", "auth", "whoami", "--json")
		require.Equal(t, exitCodeOK, code, "stderr=%s", whoamiErr)
		assert.Contains(t, whoamiOut, `"svc-mint"`)

		// 3. auth login --out-file (raw token bytes)
		tokenPath := filepath.Join(newPrivateTempDir(t), "session.token")
		code, loginOut, loginErr := harness.run(
			"",
			"--url", harness.workloadURL,
			"auth", "login",
			"--universal",
			"--client-id", minted.ClientID,
			"--client-secret", minted.ClientSecret,
			"--out-file", tokenPath,
			"--json",
		)
		require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", loginOut, loginErr)
		assert.Empty(t, loginErr)
		assert.NotContains(t, loginOut, "bvd_tok_")
		assert.NotContains(t, loginOut, minted.ClientSecret)

		var loginFileReceipt credentialReceipt
		require.NoError(t, json.Unmarshal([]byte(loginOut), &loginFileReceipt))
		assert.True(t, loginFileReceipt.CredentialSaved)
		assert.Equal(t, credentialDestinationFile, loginFileReceipt.DestinationKind)
		assert.Equal(t, tokenPath, loginFileReceipt.Path)
		assert.Equal(t, harness.workloadURL, loginFileReceipt.URL)
		assert.Equal(t, "svc-mint", loginFileReceipt.IdentityID)
		assert.Empty(t, loginFileReceipt.SecretID)
		assert.NotNil(t, loginFileReceipt.ExpiresAt)

		tokenBytes, err := os.ReadFile(tokenPath)
		require.NoError(t, err)
		tokenStr := string(tokenBytes)
		assert.True(t, strings.HasPrefix(tokenStr, "bvd_tok_"), "expected raw token bytes, got %q", tokenStr)
		assert.NotContains(t, tokenStr, "\n")
		assert.NotContains(t, loginOut, tokenStr)
		if runtime.GOOS != "windows" {
			info, statErr := os.Stat(tokenPath)
			require.NoError(t, statErr)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}

		code, whoamiOut, whoamiErr = harness.run("", "--url", harness.workloadURL, "--token-file", tokenPath, "auth", "whoami", "--json")
		require.Equal(t, exitCodeOK, code, "stderr=%s", whoamiErr)
		assert.Contains(t, whoamiOut, `"svc-mint"`)

		// 4. auth login --save-profile (stores session expiry and verifies via whoami)
		code, loginProfOut, loginProfErr := harness.run(
			"",
			"--url", harness.workloadURL,
			"auth", "login",
			"--universal",
			"--client-id", minted.ClientID,
			"--client-secret", minted.ClientSecret,
			"--save-profile", "svc-login-session",
			"--json",
		)
		require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", loginProfOut, loginProfErr)
		assert.Empty(t, loginProfErr)
		assert.NotContains(t, loginProfOut, "bvd_tok_")
		assert.NotContains(t, loginProfOut, minted.ClientSecret)

		var loginProfReceipt credentialReceipt
		require.NoError(t, json.Unmarshal([]byte(loginProfOut), &loginProfReceipt))
		assert.True(t, loginProfReceipt.CredentialSaved)
		assert.Equal(t, credentialDestinationProfile, loginProfReceipt.DestinationKind)
		assert.Equal(t, "svc-login-session", loginProfReceipt.Profile)
		assert.Equal(t, string(credstore.BackendFile), loginProfReceipt.VaultBackend)
		assert.Equal(t, harness.workloadURL, loginProfReceipt.URL)
		assert.Equal(t, "svc-mint", loginProfReceipt.IdentityID)
		assert.NotNil(t, loginProfReceipt.ExpiresAt)

		store, err = loadProfileStore()
		require.NoError(t, err)
		sessionEntry := store.Profiles["svc-login-session"]
		assert.Equal(t, harness.workloadURL, sessionEntry.URL)
		assert.True(t, sessionEntry.SessionOnly)
		assert.Equal(t, "svc-mint", sessionEntry.SessionIdentityID)
		require.NotNil(t, sessionEntry.TokenExpiresAt)
		assert.WithinDuration(t, *loginProfReceipt.ExpiresAt, *sessionEntry.TokenExpiresAt, time.Second)
		assert.Empty(t, sessionEntry.Token)
		assert.Equal(t, string(credstore.BackendFile), sessionEntry.TokenBackend)

		code, whoamiOut, whoamiErr = harness.run("", "--profile", "svc-login-session", "auth", "whoami", "--json")
		require.Equal(t, exitCodeOK, code, "stderr=%s", whoamiErr)
		assert.Contains(t, whoamiOut, `"svc-mint"`)
	})
}

func TestZeroIssuanceRequestsWhenDestinationInvalidOrPreflightFails(t *testing.T) {
	isolateProfileEnv(t)

	var apiHits atomic.Int64
	fakeServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		apiHits.Add(1)
		http.Error(writer, `{"error":"unexpected API call"}`, http.StatusInternalServerError)
	}))
	defer fakeServer.Close()

	// Seed an existing profile to test existing-profile refusal.
	code, _, stderr := runProfileCLI(
		t,
		"auth", "profile", "set", "existing-prof",
		"--url", fakeServer.URL,
		"--token", "bvd_tok_existing",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	privateDir := newPrivateTempDir(t)
	existingFile := filepath.Join(privateDir, "already-here.json")
	require.NoError(t, os.WriteFile(existingFile, []byte("keep-me"), 0o600))

	subDir := filepath.Join(privateDir, "subdir")
	require.NoError(t, os.Mkdir(subDir, 0o700))

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		// Missing destination (including --json alone)
		{
			name:     "provision missing destination",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "provision", "dev1"},
			wantCode: exitCodeUsage,
			wantErr:  "credential output destination is required",
		},
		{
			name:     "provision json alone",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--json"},
			wantCode: exitCodeUsage,
			wantErr:  "credential output destination is required",
		},
		{
			name:     "secret create missing destination",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1"},
			wantCode: exitCodeUsage,
			wantErr:  "credential output destination is required",
		},
		{
			name:     "secret create json alone",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--json"},
			wantCode: exitCodeUsage,
			wantErr:  "credential output destination is required",
		},
		{
			name:     "auth login missing destination",
			args:     []string{"--url", fakeServer.URL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s"},
			wantCode: exitCodeUsage,
			wantErr:  "credential output destination is required",
		},
		{
			name:     "auth login json alone",
			args:     []string{"--url", fakeServer.URL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s", "--json"},
			wantCode: exitCodeUsage,
			wantErr:  "credential output destination is required",
		},
		// Conflicting destinations
		{
			name:     "provision conflicting out-file and save-profile",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--out-file", filepath.Join(privateDir, "a.json"), "--save-profile", "p"},
			wantCode: exitCodeUsage,
			wantErr:  "conflicting output destinations",
		},
		{
			name:     "provision conflicting qr and stdout",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--qr", "--stdout"},
			wantCode: exitCodeUsage,
			wantErr:  "conflicting output destinations",
		},
		{
			name:     "secret create conflicting out-file and stdout",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--out-file", filepath.Join(privateDir, "a.json"), "--stdout"},
			wantCode: exitCodeUsage,
			wantErr:  "conflicting output destinations",
		},
		{
			name:     "login conflicting raw and save-profile",
			args:     []string{"--url", fakeServer.URL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s", "--raw", "--save-profile", "p"},
			wantCode: exitCodeUsage,
			wantErr:  "conflicting output destinations",
		},
		{
			name:     "login raw and json conflict",
			args:     []string{"--url", fakeServer.URL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s", "--raw", "--json"},
			wantCode: exitCodeUsage,
			wantErr:  "--raw and --json cannot be combined",
		},
		// Malformed destinations
		{
			name:     "empty out-file",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--out-file", "   "},
			wantCode: exitCodeUsage,
			wantErr:  "--out-file path cannot be empty",
		},
		{
			name:     "dash out-file",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--out-file", "-"},
			wantCode: exitCodeUsage,
			wantErr:  "pass --stdout explicitly",
		},
		{
			name:     "trailing slash out-file",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--out-file", privateDir + string(os.PathSeparator)},
			wantCode: exitCodeUsage,
			wantErr:  "path must name a file",
		},
		{
			name:     "empty save-profile",
			args:     []string{"--url", fakeServer.URL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s", "--save-profile", ""},
			wantCode: exitCodeUsage,
			wantErr:  "--save-profile name cannot be empty",
		},
		{
			name:     "control char save-profile",
			args:     []string{"--url", fakeServer.URL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s", "--save-profile", "bad\nname"},
			wantCode: exitCodeUsage,
			wantErr:  "control characters",
		},
		// Redirected QR
		{
			name:     "redirected qr rejected before API",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--qr"},
			wantCode: exitCodeUsage,
			wantErr:  "--qr requires an interactive terminal",
		},
		// Existing file / directory / profile
		{
			name:     "existing out-file rejected before API",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--out-file", existingFile},
			wantCode: exitCodeFailure,
			wantErr:  "already exists",
		},
		{
			name:     "directory destination rejected before API",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--out-file", subDir},
			wantCode: exitCodeFailure,
			wantErr:  "non-regular destination",
		},
		{
			name:     "existing profile rejected before API",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--public-url", "https://boveda.example.com", "--save-profile", "existing-prof"},
			wantCode: exitCodeFailure,
			wantErr:  "already exists",
		},
		{
			name:     "missing parent directory rejected before API",
			args:     []string{"--url", fakeServer.URL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s", "--out-file", filepath.Join(privateDir, "nonexistent", "token")},
			wantCode: exitCodeFailure,
			wantErr:  "does not exist",
		},
		// Invalid enrollment URL
		{
			name:     "invalid enrollment url query",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--public-url", "https://boveda.example.com?foo=bar", "--stdout"},
			wantCode: exitCodeUsage,
			wantErr:  "enrollment server URL must use HTTPS or loopback HTTP",
		},
		{
			name:     "invalid enrollment url userinfo",
			args:     []string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--public-url", "https://user:pass@boveda.example.com", "--stdout"},
			wantCode: exitCodeUsage,
			wantErr:  "enrollment server URL must use HTTPS or loopback HTTP",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := apiHits.Load()
			code, stdout, stderr := runProfileCLI(t, tc.args...)
			assert.Equal(t, tc.wantCode, code, "stdout=%s stderr=%s", stdout, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, tc.wantErr)
			assert.Equal(t, before, apiHits.Load(), "preflight failure must make zero API requests")
		})
	}

	// Verify existing file was never modified.
	data, err := os.ReadFile(existingFile)
	require.NoError(t, err)
	assert.Equal(t, "keep-me", string(data))

	// Test redirected QR with a real OS pipe as stdout.
	t.Run("redirected qr to os pipe rejected before API", func(t *testing.T) {
		readPipe, writePipe, err := os.Pipe()
		require.NoError(t, err)
		defer func() {
			_ = readPipe.Close()
			_ = writePipe.Close()
		}()
		var stderr bytes.Buffer
		before := apiHits.Load()
		code := runCLI(
			t.Context(),
			[]string{"--url", fakeServer.URL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--qr"},
			strings.NewReader(""),
			writePipe,
			&stderr,
		)
		assert.Equal(t, exitCodeUsage, code)
		assert.Contains(t, stderr.String(), "--qr requires an interactive terminal")
		assert.Equal(t, before, apiHits.Load())
	})

	// Test unavailable vault backend rejected before API.
	t.Run("unavailable vault backend rejected before API", func(t *testing.T) {
		unavailable := newMemoryKeyringBackend(credstore.BackendKeychain, false, "locked test keychain")
		manager, err := credstore.NewManager(credstore.Options{
			Mode:       credstore.ModeKeyring,
			OSBackends: []credstore.Backend{unavailable},
		})
		require.NoError(t, err)

		before := apiHits.Load()
		code, stdout, stderr := runCLIWithManager(
			t,
			manager,
			"--url", fakeServer.URL,
			"auth", "login", "--universal", "--client-id", "c", "--client-secret", "s",
			"--save-profile", "fresh-prof",
		)
		assert.Equal(t, exitCodeFailure, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "locked test keychain")
		assert.Equal(t, before, apiHits.Load())
	})

	// Test git-tracked destination path rejected before API (including deleted-from-disk but still in git index).
	t.Run("git-tracked destination rejected before API", func(t *testing.T) {
		gitDir := t.TempDir()
		require.NoError(t, os.Chmod(gitDir, 0o700))
		if err := exec.Command("git", "-C", gitDir, "init", "-q").Run(); err != nil {
			t.Skipf("git not available: %v", err)
		}
		trackedPath := filepath.Join(gitDir, "tracked-cred.json")
		require.NoError(t, os.WriteFile(trackedPath, []byte("placeholder"), 0o600))
		require.NoError(t, exec.Command("git", "-C", gitDir, "add", "tracked-cred.json").Run())
		// Remove from working tree so existence check passes, leaving only git index tracking.
		require.NoError(t, os.Remove(trackedPath))

		before := apiHits.Load()
		code, stdout, stderr := runProfileCLI(
			t,
			"--url", fakeServer.URL, "--token", "bvd_adm_x",
			"identity", "secret", "create", "dev1",
			"--out-file", trackedPath,
		)
		assert.Equal(t, exitCodeFailure, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "tracked by git")
		assert.Equal(t, before, apiHits.Load())

		// When git cannot inspect the repository (unavailable on PATH), fail closed inside a repo.
		t.Run("git unavailable inside repository fails closed before API", func(t *testing.T) {
			t.Setenv("PATH", "")
			beforeMissingGit := apiHits.Load()
			code, stdout, stderr := runProfileCLI(
				t,
				"--url", fakeServer.URL, "--token", "bvd_adm_x",
				"identity", "secret", "create", "dev1",
				"--out-file", trackedPath,
			)
			assert.Equal(t, exitCodeFailure, code, "stdout=%s stderr=%s", stdout, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, "git tracking status could not be verified")
			assert.Equal(t, beforeMissingGit, apiHits.Load())
		})

		// When git index is unreadable/corrupt inside a repository, fail closed before API.
		t.Run("corrupt git index fails closed before API", func(t *testing.T) {
			corruptRepo := newPrivateTempDir(t)
			require.NoError(t, exec.Command("git", "-C", corruptRepo, "init", "-q").Run())
			require.NoError(t, os.WriteFile(filepath.Join(corruptRepo, ".git", "index"), []byte("not-a-valid-git-index"), 0o600))
			beforeCorrupt := apiHits.Load()
			code, stdout, stderr := runProfileCLI(
				t,
				"--url", fakeServer.URL, "--token", "bvd_adm_x",
				"identity", "secret", "create", "dev1",
				"--out-file", filepath.Join(corruptRepo, "cred.json"),
			)
			assert.Equal(t, exitCodeFailure, code, "stdout=%s stderr=%s", stdout, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, "git tracking status could not be verified")
			assert.Equal(t, beforeCorrupt, apiHits.Load())
		})
	})

	// Test credential-bearing server URLs (valid and malformed) rejected before issuance with zero secret leakage.
	t.Run("server URL with embedded userinfo rejected before API without echoing credentials", func(t *testing.T) {
		const urlPassword = "SUPER_SECRET_URL_PASSWORD_999"
		userinfoURL := strings.Replace(fakeServer.URL, "http://", "http://operator:"+urlPassword+"@", 1)
		malformedUserinfoURL := "https://operator:" + urlPassword + "@localhost:badport"

		userinfoCases := []struct {
			name string
			args []string
		}{
			{
				name: "auth login out-file",
				args: []string{"--url", userinfoURL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s", "--out-file", filepath.Join(newPrivateTempDir(t), "tok"), "--json"},
			},
			{
				name: "auth login save-profile",
				args: []string{"--url", userinfoURL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s", "--save-profile", "userinfo-login", "--json"},
			},
			{
				name: "auth login malformed userinfo url",
				args: []string{"--url", malformedUserinfoURL, "auth", "login", "--universal", "--client-id", "c", "--client-secret", "s", "--out-file", filepath.Join(newPrivateTempDir(t), "tok-bad"), "--json"},
			},
			{
				name: "identity secret create out-file",
				args: []string{"--url", userinfoURL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--out-file", filepath.Join(newPrivateTempDir(t), "mint.json"), "--json"},
			},
			{
				name: "identity secret create save-profile",
				args: []string{"--url", userinfoURL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--save-profile", "userinfo-mint", "--json"},
			},
			{
				name: "identity secret create malformed userinfo url",
				args: []string{"--url", malformedUserinfoURL, "--token", "bvd_adm_x", "identity", "secret", "create", "dev1", "--out-file", filepath.Join(newPrivateTempDir(t), "mint-bad.json"), "--json"},
			},
			{
				name: "identity provision out-file",
				args: []string{"--url", userinfoURL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--public-url", "https://boveda.example.com", "--out-file", filepath.Join(newPrivateTempDir(t), "enroll.json"), "--json"},
			},
			{
				name: "identity provision malformed userinfo url",
				args: []string{"--url", malformedUserinfoURL, "--token", "bvd_adm_x", "identity", "provision", "dev1", "--public-url", "https://boveda.example.com", "--out-file", filepath.Join(newPrivateTempDir(t), "enroll-bad.json"), "--json"},
			},
		}

		for _, tc := range userinfoCases {
			t.Run(tc.name, func(t *testing.T) {
				before := apiHits.Load()
				code, stdout, stderr := runProfileCLI(t, tc.args...)
				assert.Equal(t, exitCodeUsage, code, "stdout=%s stderr=%s", stdout, stderr)
				assert.Empty(t, stdout)
				assert.Contains(t, stderr, "userinfo credentials")
				assert.NotContains(t, stderr, urlPassword, "error must never echo URL credentials")
				assert.Equal(t, before, apiHits.Load())
			})
		}

		// Verify profiles.json never persisted any credential-bearing URL.
		profilesPath, err := userConfigPath("profiles.json")
		require.NoError(t, err)
		rawProfiles, err := os.ReadFile(profilesPath)
		require.NoError(t, err)
		assert.NotContains(t, string(rawProfiles), urlPassword)
	})
}

func TestPOSIXFileSecurityRejections(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission and symlink tests run on Unix")
	}

	isolateProfileEnv(t)

	var apiHits atomic.Int64
	fakeServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		apiHits.Add(1)
		http.Error(writer, `{"error":"unexpected API call"}`, http.StatusInternalServerError)
	}))
	defer fakeServer.Close()

	baseDir := t.TempDir()

	// 1. Insecure parent directory modes (0755, 0750, 0770, 0705).
	for _, mode := range []os.FileMode{0o755, 0o750, 0o770, 0o705} {
		t.Run(fmt.Sprintf("insecure parent mode %04o", mode), func(t *testing.T) {
			dir := filepath.Join(baseDir, fmt.Sprintf("mode-%04o", mode))
			require.NoError(t, os.Mkdir(dir, 0o700))
			require.NoError(t, os.Chmod(dir, mode))
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

			code, stdout, stderr := runProfileCLI(
				t,
				"--url", fakeServer.URL, "--token", "bvd_adm_x",
				"identity", "secret", "create", "dev1",
				"--out-file", filepath.Join(dir, "cred.json"),
			)
			assert.Equal(t, exitCodeFailure, code)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, "insecure parent directory")
			assert.Zero(t, apiHits.Load())
		})
	}

	// 2. Dangling symlink at destination.
	t.Run("dangling symlink destination rejected", func(t *testing.T) {
		dir := newPrivateTempDir(t)
		symTarget := filepath.Join(dir, "sym-cred.json")
		require.NoError(t, os.Symlink(filepath.Join(dir, "does-not-exist"), symTarget))

		code, stdout, stderr := runProfileCLI(
			t,
			"--url", fakeServer.URL, "--token", "bvd_adm_x",
			"identity", "secret", "create", "dev1",
			"--out-file", symTarget,
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "symlink")
		assert.Zero(t, apiHits.Load())
	})

	// 3. Symlink parent directory rejected.
	t.Run("symlink parent directory rejected", func(t *testing.T) {
		realDir := newPrivateTempDir(t)
		linkParent := filepath.Join(newPrivateTempDir(t), "link-parent")
		require.NoError(t, os.Symlink(realDir, linkParent))

		code, stdout, stderr := runProfileCLI(
			t,
			"--url", fakeServer.URL, "--token", "bvd_adm_x",
			"identity", "secret", "create", "dev1",
			"--out-file", filepath.Join(linkParent, "cred.json"),
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "symlink")
		assert.Zero(t, apiHits.Load())
	})

	// 4. Symlink ancestor directory rejected.
	t.Run("symlink ancestor directory rejected", func(t *testing.T) {
		realDir := newPrivateTempDir(t)
		nested := filepath.Join(realDir, "nested")
		require.NoError(t, os.Mkdir(nested, 0o700))
		linkAncestor := filepath.Join(newPrivateTempDir(t), "link-ancestor")
		require.NoError(t, os.Symlink(realDir, linkAncestor))

		code, stdout, stderr := runProfileCLI(
			t,
			"--url", fakeServer.URL, "--token", "bvd_adm_x",
			"identity", "secret", "create", "dev1",
			"--out-file", filepath.Join(linkAncestor, "nested", "cred.json"),
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "symlink")
		assert.Zero(t, apiHits.Load())
	})

	// 5. Non-regular destination (FIFO).
	t.Run("named pipe destination rejected", func(t *testing.T) {
		dir := newPrivateTempDir(t)
		fifoPath := filepath.Join(dir, "cred.fifo")
		if err := exec.Command("mkfifo", fifoPath).Run(); err != nil {
			t.Skipf("mkfifo unavailable: %v", err)
		}

		code, stdout, stderr := runProfileCLI(
			t,
			"--url", fakeServer.URL, "--token", "bvd_adm_x",
			"identity", "secret", "create", "dev1",
			"--out-file", fifoPath,
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "non-regular")
		assert.Zero(t, apiHits.Load())
	})
}

func TestSentinelNeverLeaksOnBackendFailure(t *testing.T) {
	isolateProfileEnv(t)

	const (
		sentinelSecret = "bvd_sec_SENTINEL_NEVER_LEAK_SECRET_999"
		sentinelToken  = "bvd_tok_SENTINEL_NEVER_LEAK_TOKEN_999"
	)

	var secretRevoked atomic.Bool
	var tokenRevoked atomic.Bool

	fakeServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities/leak-test/secrets":
			_ = json.NewEncoder(writer).Encode(client.CreateClientSecretResponse{
				SecretID:     "csec_leak_1",
				ClientID:     "leak-test",
				ClientSecret: sentinelSecret,
				Prefix:       "bvd_sec_SENT",
				CreatedAt:    time.Now().UTC(),
			})
		case request.Method == http.MethodDelete && request.URL.Path == "/v1/admin/identities/leak-test/secrets/csec_leak_1":
			secretRevoked.Store(true)
			writer.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodPost && request.URL.Path == "/v1/auth/universal/login":
			_ = json.NewEncoder(writer).Encode(client.TokenResponse{
				AccessToken:  sentinelToken,
				TokenType:    "Bearer",
				ExpiresAt:    time.Now().UTC().Add(15 * time.Minute),
				MaxExpiresAt: time.Now().UTC().Add(2 * time.Hour),
				IdentityID:   "leak-test",
				IdentityName: "leak-test",
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/auth/token/revoke":
			tokenRevoked.Store(true)
			writer.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer fakeServer.Close()

	leakingManager, err := credstore.NewManager(credstore.Options{
		Mode:       credstore.ModeKeyring,
		OSBackends: []credstore.Backend{&leakingFailureBackend{name: credstore.BackendKeychain}},
	})
	require.NoError(t, err)

	code, stdout, stderr := runCLIWithManager(
		t,
		leakingManager,
		"--url", fakeServer.URL, "--token", "bvd_adm_x",
		"identity", "secret", "create", "leak-test",
		"--save-profile", "leak-prof-1",
		"--json",
	)
	assert.NotEqual(t, exitCodeOK, code)
	assert.Empty(t, stdout)
	assert.NotContains(t, stderr, sentinelSecret, "sentinel secret must never appear in stderr on backend failure")
	assert.Contains(t, stderr, "csec_leak_1")
	assert.Contains(t, stderr, "revoked newly minted client secret")
	assert.True(t, secretRevoked.Load(), "newly minted client secret must be revoked after vault backend failure")

	code, stdout, stderr = runCLIWithManager(
		t,
		leakingManager,
		"--url", fakeServer.URL,
		"auth", "login", "--universal", "--client-id", "leak-test", "--client-secret", sentinelSecret,
		"--save-profile", "leak-prof-2",
		"--json",
	)
	assert.NotEqual(t, exitCodeOK, code)
	assert.Empty(t, stdout)
	assert.NotContains(t, stderr, sentinelToken, "sentinel token must never appear in stderr on backend failure")
	assert.NotContains(t, stderr, sentinelSecret)
	assert.Contains(t, stderr, "revoked newly issued session token")
	assert.True(t, tokenRevoked.Load(), "newly issued login token must be revoked after vault backend failure")
}

func TestPostIssuanceFailuresAndCompensation(t *testing.T) {
	t.Run("interrupted write cleans temp state revokes secret and preserves provisioned identity with cleanup guidance", func(t *testing.T) {
		harness := newTestHarness(t)
		dir := newPrivateTempDir(t)
		target := filepath.Join(dir, "interrupted.json")

		code, stdout, stderr := runCLIWithAppConfig(
			t,
			func(app *cliApp) {
				app.credentialFileHooks.writeErr = errors.New("simulated disk full")
			},
			"--url", harness.adminURL, "--token", harness.bootstrapToken,
			"identity", "provision", "interrupted-dev",
			"--id", "interrupted-dev",
			"--public-url", harness.adminURL,
			"--out-file", target,
			"--json",
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "simulated disk full")
		assert.Contains(t, stderr, "revoked client secret")
		assert.Contains(t, stderr, "preserved newly created identity")
		assert.Contains(t, stderr, "boveda identity delete interrupted-dev")
		assert.NotContains(t, stderr, "bvd_sec_")

		// No target file and no leftover temporary files.
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries, "interrupted write must leave zero files behind")

		// Provisioned identity is preserved with its owned secret revoked (no non-atomic DELETE).
		idOut := harness.mustAdmin("", "identity", "get", "interrupted-dev", "--json")
		var identity client.Identity
		require.NoError(t, json.Unmarshal([]byte(idOut), &identity))
		require.Len(t, identity.ClientSecrets, 1)
		assert.NotNil(t, identity.ClientSecrets[0].RevokedAt, "newly minted secret must be revoked")
	})

	t.Run("sync failure cleans temp state and revokes client secret while preserving preexisting identity", func(t *testing.T) {
		harness := newTestHarness(t)
		harness.mustAdmin("", "identity", "create", "preexisting-svc", "--id", "preexisting-svc", "--auth-type", "universal", "--json")

		// Mint one valid existing secret first.
		keepPath := filepath.Join(newPrivateTempDir(t), "keep.json")
		harness.mustAdmin("", "identity", "secret", "create", "preexisting-svc", "--out-file", keepPath, "--json")

		failDir := newPrivateTempDir(t)
		failPath := filepath.Join(failDir, "sync-fail.json")
		code, stdout, stderr := runCLIWithAppConfig(
			t,
			func(app *cliApp) {
				app.credentialFileHooks.syncErr = errors.New("simulated fsync EIO")
			},
			"--url", harness.adminURL, "--token", harness.bootstrapToken,
			"identity", "secret", "create", "preexisting-svc",
			"--out-file", failPath,
			"--json",
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "simulated fsync EIO")
		assert.Contains(t, stderr, "revoked newly minted client secret")
		assert.NotContains(t, stderr, "bvd_sec_")

		entries, err := os.ReadDir(failDir)
		require.NoError(t, err)
		assert.Empty(t, entries)

		// Preexisting identity MUST still exist, with original secret active and failed secret revoked.
		idOut := harness.mustAdmin("", "identity", "get", "preexisting-svc", "--json")
		var identity client.Identity
		require.NoError(t, json.Unmarshal([]byte(idOut), &identity))
		require.Len(t, identity.ClientSecrets, 2)
		activeCount := 0
		revokedCount := 0
		for _, sec := range identity.ClientSecrets {
			if sec.RevokedAt == nil {
				activeCount++
			} else {
				revokedCount++
			}
		}
		assert.Equal(t, 1, activeCount, "existing secret must remain active")
		assert.Equal(t, 1, revokedCount, "newly minted secret from failed write must be revoked")
	})

	t.Run("provision preserves concurrently modified identity and still revokes owned secret", func(t *testing.T) {
		harness := newTestHarness(t)
		dir := newPrivateTempDir(t)
		target := filepath.Join(dir, "modified-race.json")

		code, stdout, stderr := runCLIWithAppConfig(
			t,
			func(app *cliApp) {
				app.credentialFileHooks.beforePublish = func(string) error {
					// Simulate another operator modifying the newly provisioned identity before commit fails.
					harness.mustAdmin("", "identity", "update", "concurrent-mod", "--description", "modified concurrently", "--json")
					return errors.New("simulated commit failure")
				}
			},
			"--url", harness.adminURL, "--token", harness.bootstrapToken,
			"identity", "provision", "concurrent-mod",
			"--id", "concurrent-mod",
			"--public-url", harness.adminURL,
			"--out-file", target,
			"--json",
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "preserved identity")
		assert.Contains(t, stderr, "revoked client secret")
		assert.NotContains(t, stderr, "bvd_sec_")

		idOut := harness.mustAdmin("", "identity", "get", "concurrent-mod", "--json")
		var identity client.Identity
		require.NoError(t, json.Unmarshal([]byte(idOut), &identity))
		assert.Equal(t, "modified concurrently", identity.Description)
		require.Len(t, identity.ClientSecrets, 1)
		assert.NotNil(t, identity.ClientSecrets[0].RevokedAt, "owned secret must still be revoked")
	})

	t.Run("parent directory renamed before publish fails closed cleans temp file and revokes secret", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix open-dirfd rename race test runs on Unix")
		}
		harness := newTestHarness(t)
		harness.mustAdmin("", "identity", "create", "rename-race", "--id", "rename-race", "--auth-type", "universal", "--json")

		root := newPrivateTempDir(t)
		parentDir := filepath.Join(root, "orig")
		renamedDir := filepath.Join(root, "moved")
		require.NoError(t, os.Mkdir(parentDir, 0o700))
		require.NoError(t, os.Chmod(parentDir, 0o700))
		target := filepath.Join(parentDir, "cred.json")

		code, stdout, stderr := runCLIWithAppConfig(
			t,
			func(app *cliApp) {
				app.credentialFileHooks.beforePublish = func(string) error {
					return os.Rename(parentDir, renamedDir)
				}
			},
			"--url", harness.adminURL, "--token", harness.bootstrapToken,
			"identity", "secret", "create", "rename-race",
			"--out-file", target,
			"--json",
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "revoked newly minted client secret")
		assert.NotContains(t, stderr, "bvd_sec_")

		// Neither the original path nor the renamed directory contains a published or temp file.
		_, err := os.Stat(target)
		require.ErrorIs(t, err, os.ErrNotExist)
		movedEntries, err := os.ReadDir(renamedDir)
		require.NoError(t, err)
		assert.Empty(t, movedEntries, "temporary file must be removed when parent directory was renamed")

		// Newly minted secret was revoked on the server.
		idOut := harness.mustAdmin("", "identity", "get", "rename-race", "--json")
		var identity client.Identity
		require.NoError(t, json.Unmarshal([]byte(idOut), &identity))
		require.Len(t, identity.ClientSecrets, 1)
		assert.NotNil(t, identity.ClientSecrets[0].RevokedAt)

		// Direct unit check: checkCredentialPathNotGitTracked fails closed when parent is missing.
		require.Error(t, checkCredentialPathNotGitTracked(target))
	})

	t.Run("commit-time file race preserves winner and revokes loser credential", func(t *testing.T) {
		harness := newTestHarness(t)
		harness.mustAdmin("", "identity", "create", "race-login", "--id", "race-login", "--auth-type", "universal", "--network", "any", "--json")
		credsFile := filepath.Join(newPrivateTempDir(t), "creds.json")
		harness.mustAdmin("", "identity", "secret", "create", "race-login", "--out-file", credsFile, "--json")
		rawCreds, err := os.ReadFile(credsFile)
		require.NoError(t, err)
		var minted client.CreateClientSecretResponse
		require.NoError(t, json.Unmarshal(rawCreds, &minted))

		dir := newPrivateTempDir(t)
		target := filepath.Join(dir, "token.txt")

		code, stdout, stderr := runCLIWithAppConfig(
			t,
			func(app *cliApp) {
				app.credentialFileHooks.beforePublish = func(path string) error {
					return os.WriteFile(path, []byte("winner-token"), 0o600)
				}
			},
			"--url", harness.workloadURL,
			"auth", "login", "--universal",
			"--client-id", minted.ClientID, "--client-secret", minted.ClientSecret,
			"--out-file", target,
			"--json",
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "already exists")
		assert.Contains(t, stderr, "revoked newly issued session token")
		assert.NotContains(t, stderr, "bvd_tok_")

		// Winner file untouched and no temp files left behind.
		winnerBytes, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, "winner-token", string(winnerBytes))
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 1)
	})

	t.Run("profile save failure rolls back vault entry preserves existing profiles and revokes issued credential", func(t *testing.T) {
		harness := newTestHarness(t)
		harness.mustAdmin("", "identity", "create", "prof-fail", "--id", "prof-fail", "--auth-type", "universal", "--json")

		// Seed an existing profile that must remain intact.
		code, _, stderr := harness.run("", "auth", "profile", "set", "keep-prof", "--url", harness.adminURL, "--token", harness.bootstrapToken)
		require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

		code, stdout, stderr := runCLIWithAppConfig(
			t,
			func(app *cliApp) {
				app.saveProfileStoreHook = func(profileStore) error {
					return errors.New("simulated profiles.json write failure")
				}
			},
			"--url", harness.adminURL, "--token", harness.bootstrapToken,
			"identity", "secret", "create", "prof-fail",
			"--save-profile", "new-failed-prof",
			"--json",
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "simulated profiles.json write failure")
		assert.Contains(t, stderr, "revoked newly minted client secret")
		assert.NotContains(t, stderr, "bvd_sec_")

		// Existing profile preserved; failed profile absent; vault entry rolled back.
		store, err := loadProfileStore()
		require.NoError(t, err)
		assert.Contains(t, store.Profiles, "keep-prof")
		assert.NotContains(t, store.Profiles, "new-failed-prof")

		vaultPath, err := userConfigPath(credstore.DefaultFileName)
		require.NoError(t, err)
		fileBackend := credstore.NewFileBackend(credstore.FileOptions{
			Path:        vaultPath,
			KeyFilePath: os.Getenv(envBovedaVaultKeyFile),
		})
		_, err = fileBackend.Get(t.Context(), credstore.ProfileClientSecretAccount("new-failed-prof"))
		require.ErrorIs(t, err, credstore.ErrNotFound)

		// Newly minted secret was revoked on the server.
		idOut := harness.mustAdmin("", "identity", "get", "prof-fail", "--json")
		var identity client.Identity
		require.NoError(t, json.Unmarshal([]byte(idOut), &identity))
		require.Len(t, identity.ClientSecrets, 1)
		assert.NotNil(t, identity.ClientSecrets[0].RevokedAt)
	})
}

func TestFailedCompensationAndUnknownIssuanceOutcome(t *testing.T) {
	t.Run("failed revocation reports reconciliation guidance and safe IDs without secret", func(t *testing.T) {
		isolateProfileEnv(t)
		const sentinelSecret = "bvd_sec_COMP_FAIL_SENTINEL"

		fakeServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.Header().Set("Content-Type", "application/json")
			switch {
			case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities/comp-id/secrets":
				_ = json.NewEncoder(writer).Encode(client.CreateClientSecretResponse{
					SecretID:     "csec_comp_fail",
					ClientID:     "comp-id",
					ClientSecret: sentinelSecret,
					Prefix:       "bvd_sec_COMP",
					CreatedAt:    time.Now().UTC(),
				})
			case request.Method == http.MethodDelete && request.URL.Path == "/v1/admin/identities/comp-id/secrets/csec_comp_fail":
				writer.WriteHeader(http.StatusInternalServerError)
				_, _ = writer.Write([]byte(`{"error":"storage offline","code":"internal_error"}`))
			default:
				http.NotFound(writer, request)
			}
		}))
		defer fakeServer.Close()

		target := filepath.Join(newPrivateTempDir(t), "out.json")
		code, stdout, stderr := runCLIWithAppConfig(
			t,
			func(app *cliApp) {
				app.credentialFileHooks.writeErr = errors.New("simulated write failure")
			},
			"--url", fakeServer.URL, "--token", "bvd_adm_x",
			"identity", "secret", "create", "comp-id",
			"--out-file", target,
			"--json",
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.NotContains(t, stderr, sentinelSecret)
		assert.Contains(t, stderr, "csec_comp_fail")
		assert.Contains(t, stderr, "comp-id")
		assert.Contains(t, stderr, "boveda identity secret revoke comp-id csec_comp_fail")
	})

	t.Run("issuance timeout or 5xx never retries minting and reports reconciliation guidance", func(t *testing.T) {
		isolateProfileEnv(t)

		var secretMintCalls atomic.Int64
		var loginCalls atomic.Int64
		fakeServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.Header().Set("Content-Type", "application/json")
			switch request.URL.Path {
			case "/v1/admin/identities/timeout-id/secrets":
				secretMintCalls.Add(1)
				writer.WriteHeader(http.StatusServiceUnavailable)
				_, _ = writer.Write([]byte(`{"error":"upstream timeout","code":"unavailable"}`))
			case "/v1/auth/universal/login":
				loginCalls.Add(1)
				writer.WriteHeader(http.StatusGatewayTimeout)
				_, _ = writer.Write([]byte(`{"error":"gateway timeout","code":"timeout"}`))
			default:
				http.NotFound(writer, request)
			}
		}))
		defer fakeServer.Close()

		code, stdout, stderr := runProfileCLI(
			t,
			"--url", fakeServer.URL, "--token", "bvd_adm_x",
			"identity", "secret", "create", "timeout-id",
			"--out-file", filepath.Join(newPrivateTempDir(t), "s.json"),
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Equal(t, int64(1), secretMintCalls.Load(), "must never automatically retry secret minting on uncertain outcome")
		assert.Contains(t, stderr, "did not retry automatically")
		assert.Contains(t, stderr, "boveda identity get timeout-id")

		code, stdout, stderr = runProfileCLI(
			t,
			"--url", fakeServer.URL,
			"auth", "login", "--universal",
			"--client-id", "timeout-id", "--client-secret", "bvd_sec_SENSITIVE_INPUT",
			"--out-file", filepath.Join(newPrivateTempDir(t), "tok"),
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Equal(t, int64(1), loginCalls.Load(), "must never automatically retry login on uncertain outcome")
		assert.Contains(t, stderr, "did not retry automatically")
		assert.Contains(t, stderr, "boveda identity revoke-tokens timeout-id")
		assert.NotContains(t, stderr, "bvd_sec_SENSITIVE_INPUT")
	})

	t.Run("provision CreateClientSecret uncertain outcome preserves identity when secret was created server-side", func(t *testing.T) {
		isolateProfileEnv(t)

		createdAt := time.Now().UTC().Truncate(time.Second)
		var deleteCalled atomic.Bool
		var mintAttempts atomic.Int64

		fakeServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.Header().Set("Content-Type", "application/json")
			switch {
			case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities":
				_ = json.NewEncoder(writer).Encode(client.Identity{
					ID:           "uncertain-dev",
					Name:         "uncertain-dev",
					AuthType:     client.AuthTypeUniversal,
					NetworkScope: client.NetworkScopePrivateOnly,
					CreatedAt:    createdAt,
					UpdatedAt:    createdAt,
				})
			case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities/uncertain-dev/secrets":
				mintAttempts.Add(1)
				// Simulate server having minted the secret, then failing with 504 before returning it.
				writer.WriteHeader(http.StatusGatewayTimeout)
				_, _ = writer.Write([]byte(`{"error":"timeout after write"}`))
			case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/identities/uncertain-dev":
				_ = json.NewEncoder(writer).Encode(client.Identity{
					ID:           "uncertain-dev",
					Name:         "uncertain-dev",
					AuthType:     client.AuthTypeUniversal,
					NetworkScope: client.NetworkScopePrivateOnly,
					ClientSecrets: []client.IdentitySecretRecord{
						{ID: "csec_unknown_minted", Prefix: "bvd_sec_x", CreatedAt: createdAt},
					},
					CreatedAt: createdAt,
					UpdatedAt: createdAt.Add(time.Second),
				})
			case request.Method == http.MethodDelete && request.URL.Path == "/v1/admin/identities/uncertain-dev":
				deleteCalled.Store(true)
				writer.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(writer, request)
			}
		}))
		defer fakeServer.Close()

		code, stdout, stderr := runProfileCLI(
			t,
			"--url", fakeServer.URL, "--token", "bvd_adm_x",
			"identity", "provision", "uncertain-dev",
			"--id", "uncertain-dev",
			"--public-url", "https://boveda.example.com",
			"--out-file", filepath.Join(newPrivateTempDir(t), "enroll.json"),
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Equal(t, int64(1), mintAttempts.Load(), "must not retry secret minting")
		assert.False(t, deleteCalled.Load(), "must not blindly delete identity when server-side secret exists")
		assert.Contains(t, stderr, "preserved identity")
		assert.Contains(t, stderr, "reconcile")
	})
}

func TestConcurrentProtectedWritersProduceSingleWinnerNoOverwrite(t *testing.T) {
	t.Run("concurrent --out-file writers", func(t *testing.T) {
		harness := newTestHarness(t)
		harness.mustAdmin("", "identity", "create", "race-file-id", "--id", "race-file-id", "--auth-type", "universal", "--json")

		dir := newPrivateTempDir(t)
		target := filepath.Join(dir, "shared-secret.json")

		const workers = 6
		start := make(chan struct{})
		var (
			waitGroup     sync.WaitGroup
			winners       atomic.Int64
			winnerReceipt credentialReceipt
			mu            sync.Mutex
		)

		for range workers {
			waitGroup.Go(func() {
				<-start
				code, stdout, _ := harness.runAdmin(
					"",
					"identity", "secret", "create", "race-file-id",
					"--out-file", target,
					"--json",
				)
				if code == exitCodeOK {
					winners.Add(1)
					var receipt credentialReceipt
					if err := json.Unmarshal([]byte(stdout), &receipt); err == nil {
						mu.Lock()
						winnerReceipt = receipt
						mu.Unlock()
					}
				}
			})
		}
		close(start)
		waitGroup.Wait()

		assert.Equal(t, int64(1), winners.Load(), "concurrent --out-file writers must produce exactly one winner")

		// Winning file matches winner receipt and no temp files remain.
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		raw, err := os.ReadFile(target)
		require.NoError(t, err)
		var minted client.CreateClientSecretResponse
		require.NoError(t, json.Unmarshal(raw, &minted))
		assert.Equal(t, winnerReceipt.SecretID, minted.SecretID)

		// Exactly one active secret on server; every loser that minted must have revoked its secret.
		idOut := harness.mustAdmin("", "identity", "get", "race-file-id", "--json")
		var identity client.Identity
		require.NoError(t, json.Unmarshal([]byte(idOut), &identity))
		activeIDs := make([]string, 0, len(identity.ClientSecrets))
		for _, sec := range identity.ClientSecrets {
			if sec.RevokedAt == nil {
				activeIDs = append(activeIDs, sec.ID)
			}
		}
		assert.Equal(t, []string{winnerReceipt.SecretID}, activeIDs, "all losing writers must revoke their issued secrets")
	})

	t.Run("concurrent --save-profile writers", func(t *testing.T) {
		harness := newTestHarness(t)
		harness.mustAdmin("", "identity", "create", "race-prof-id", "--id", "race-prof-id", "--auth-type", "universal", "--json")

		const workers = 6
		start := make(chan struct{})
		var (
			waitGroup     sync.WaitGroup
			winners       atomic.Int64
			winnerReceipt credentialReceipt
			mu            sync.Mutex
		)

		for range workers {
			waitGroup.Go(func() {
				<-start
				code, stdout, _ := harness.runAdmin(
					"",
					"identity", "secret", "create", "race-prof-id",
					"--save-profile", "shared-race-profile",
					"--json",
				)
				if code == exitCodeOK {
					winners.Add(1)
					var receipt credentialReceipt
					if err := json.Unmarshal([]byte(stdout), &receipt); err == nil {
						mu.Lock()
						winnerReceipt = receipt
						mu.Unlock()
					}
				}
			})
		}
		close(start)
		waitGroup.Wait()

		assert.Equal(t, int64(1), winners.Load(), "concurrent --save-profile writers must produce exactly one winner")

		// Saved profile authenticates cleanly.
		code, whoamiOut, stderr := harness.run("", "--profile", "shared-race-profile", "auth", "whoami", "--json")
		require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
		assert.Contains(t, whoamiOut, `"race-prof-id"`)

		// Only the winning secret remains active on the server.
		idOut := harness.mustAdmin("", "identity", "get", "race-prof-id", "--json")
		var identity client.Identity
		require.NoError(t, json.Unmarshal([]byte(idOut), &identity))
		activeIDs := make([]string, 0, len(identity.ClientSecrets))
		for _, sec := range identity.ClientSecrets {
			if sec.RevokedAt == nil {
				activeIDs = append(activeIDs, sec.ID)
			}
		}
		assert.Equal(t, []string{winnerReceipt.SecretID}, activeIDs)
	})
}

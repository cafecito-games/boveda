// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/credstore"
	"github.com/cafecito-games/boveda/server/internal/crypto"
)

func isolateVaultEnv(t *testing.T) {
	t.Helper()
	keyBytes, err := crypto.GenerateKey()
	require.NoError(t, err, "generate test vault key")
	keyFile := filepath.Join(t.TempDir(), "vault.key")
	require.NoError(t, os.WriteFile(keyFile, []byte(hex.EncodeToString(keyBytes)+"\n"), 0o600))

	t.Setenv(envBovedaVaultBackend, string(credstore.ModeFile))
	t.Setenv(envBovedaVaultKeyFile, keyFile)
	t.Setenv(envBovedaVaultPassphrase, "")
	t.Setenv(envBovedaVaultPassphraseFile, "")
}

func isolateProfileEnv(t *testing.T) {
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
}

func loadVaultSecretForTest(t *testing.T, profileName, field string) string {
	t.Helper()
	store, err := loadProfileStore()
	require.NoError(t, err)
	app := newCLIApp(strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	entry, exists := store.Profiles[profileName]
	require.True(t, exists, "profile %q missing", profileName)
	switch field {
	case "client_secret":
		secret, err := app.loadProfileClientSecret(store, profileName, entry)
		require.NoError(t, err)
		return secret
	case "token":
		token, err := app.loadProfileToken(store, profileName, entry)
		require.NoError(t, err)
		return token
	default:
		t.Fatalf("unexpected secret field %q", field)
		return ""
	}
}

func runProfileCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := runCLI(t.Context(), args, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestAuthProfileSetMigratesClientSecretToTokenFile(t *testing.T) {
	isolateProfileEnv(t)

	// Start with a default Universal Auth profile.
	code, _, stderr := runProfileCLI(
		t,
		"auth", "profile", "set", "work",
		"--url", "https://boveda.example.com",
		"--client-id", "cid-work",
		"--client-secret", "bvd_cs_super_secret_value",
		"--default",
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Add a second non-default profile to verify default status is preserved on "work".
	code, _, stderr = runProfileCLI(
		t,
		"auth", "profile", "set", "other",
		"--url", "https://other.example.com",
		"--token", "bvd_tok_other",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Migrate "work" to a broker token sink without re-passing --url or --default.
	code, stdout, stderr := runProfileCLI(
		t,
		"auth", "profile", "set", "work",
		"--token-file", "/run/boveda/work-token",
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)
	assert.NotContains(t, stdout, "bvd_cs_super_secret_value")

	var updated map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &updated))
	assert.Equal(t, "work", updated["name"])
	assert.Equal(t, "https://boveda.example.com", updated["url"])
	assert.Equal(t, "/run/boveda/work-token", updated["token_file"])
	assert.Equal(t, true, updated["default"])
	assert.NotContains(t, updated, "client_id")
	assert.NotContains(t, updated, "has_client_secret")
	assert.NotContains(t, updated, "warnings")

	// Verify profiles.json on disk no longer contains the client secret or client ID.
	storePath, err := userConfigPath("profiles.json")
	require.NoError(t, err)
	rawStore, err := os.ReadFile(storePath)
	require.NoError(t, err)
	assert.NotContains(t, string(rawStore), "bvd_cs_super_secret_value")
	assert.NotContains(t, string(rawStore), "cid-work")

	store, err := loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, "work", store.DefaultProfile)
	work := store.Profiles["work"]
	assert.Equal(t, "https://boveda.example.com", work.URL)
	assert.Equal(t, "/run/boveda/work-token", work.TokenFile)
	assert.Empty(t, work.ClientID)
	assert.Empty(t, work.ClientSecret)
	assert.Empty(t, work.Token)
	assert.Empty(t, work.IdentityID)
	assert.Empty(t, work.Audience)
}

func TestAuthProfileSetSwitchesBetweenAuthMethods(t *testing.T) {
	isolateProfileEnv(t)

	// Create token-file profile as default.
	code, _, stderr := runProfileCLI(
		t,
		"auth", "profile", "set", "host",
		"--url", "https://boveda.example.com",
		"--token-file", "/run/boveda/host-token",
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Switch back to --client-secret alone: must clear token_file while preserving url and default.
	code, stdout, stderr := runProfileCLI(
		t,
		"auth", "profile", "set", "host",
		"--client-secret", "bvd_cs_only_secret",
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)
	assert.NotContains(t, stdout, "bvd_cs_only_secret")

	store, err := loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, "host", store.DefaultProfile)
	assert.Equal(t, "https://boveda.example.com", store.Profiles["host"].URL)
	assert.Empty(t, store.Profiles["host"].TokenFile)
	assert.Empty(t, store.Profiles["host"].ClientSecret, "client secret must not be stored in plaintext in profiles.json")
	assert.Equal(t, string(credstore.BackendFile), store.Profiles["host"].ClientSecretBackend)
	assert.Equal(t, "bvd_cs_only_secret", loadVaultSecretForTest(t, "host", "client_secret"))

	// Set --client-id on existing universal profile: preserves client_secret.
	code, _, stderr = runProfileCLI(
		t,
		"auth", "profile", "set", "host",
		"--client-id", "cid-host",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	store, err = loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, "cid-host", store.Profiles["host"].ClientID)
	assert.Empty(t, store.Profiles["host"].ClientSecret)
	assert.Equal(t, string(credstore.BackendFile), store.Profiles["host"].ClientSecretBackend)
	assert.Equal(t, "bvd_cs_only_secret", loadVaultSecretForTest(t, "host", "client_secret"))

	// Rotate --client-secret: preserves client_id.
	code, _, stderr = runProfileCLI(
		t,
		"auth", "profile", "set", "host",
		"--client-secret", "bvd_cs_rotated",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	store, err = loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, "cid-host", store.Profiles["host"].ClientID)
	assert.Empty(t, store.Profiles["host"].ClientSecret)
	assert.Equal(t, "bvd_cs_rotated", loadVaultSecretForTest(t, "host", "client_secret"))

	// Switch to --token-file then back to --client-id + --client-secret.
	code, _, stderr = runProfileCLI(t, "auth", "profile", "set", "host", "--token-file", "/run/boveda/new-token")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	code, _, stderr = runProfileCLI(
		t,
		"auth", "profile", "set", "host",
		"--client-id", "cid-new",
		"--client-secret", "bvd_cs_new",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	store, err = loadProfileStore()
	require.NoError(t, err)
	assert.Empty(t, store.Profiles["host"].TokenFile)
	assert.Equal(t, "cid-new", store.Profiles["host"].ClientID)
	assert.Empty(t, store.Profiles["host"].ClientSecret)
	assert.Equal(t, "bvd_cs_new", loadVaultSecretForTest(t, "host", "client_secret"))

	// Switch to OIDC with audience: clears client_id and client_secret.
	code, _, stderr = runProfileCLI(
		t,
		"auth", "profile", "set", "host",
		"--identity-id", "ci-runner",
		"--audience", "https://boveda.example.com",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	store, err = loadProfileStore()
	require.NoError(t, err)
	assert.Empty(t, store.Profiles["host"].ClientID)
	assert.Empty(t, store.Profiles["host"].ClientSecret)
	assert.Empty(t, store.Profiles["host"].ClientSecretBackend)
	assert.Equal(t, "ci-runner", store.Profiles["host"].IdentityID)
	assert.Equal(t, "https://boveda.example.com", store.Profiles["host"].Audience)

	// Clear optional OIDC audience override while keeping identity_id.
	code, _, stderr = runProfileCLI(t, "auth", "profile", "set", "host", "--audience", "")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	store, err = loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, "ci-runner", store.Profiles["host"].IdentityID)
	assert.Empty(t, store.Profiles["host"].Audience)

	// Re-set audience then switch to static --token: clears both identity_id and audience.
	code, _, stderr = runProfileCLI(t, "auth", "profile", "set", "host", "--audience", "https://aud.example.com")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	code, _, stderr = runProfileCLI(t, "auth", "profile", "set", "host", "--token", "bvd_tok_static")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	store, err = loadProfileStore()
	require.NoError(t, err)
	assert.Empty(t, store.Profiles["host"].Token, "static token must not be stored in plaintext in profiles.json")
	assert.Equal(t, string(credstore.BackendFile), store.Profiles["host"].TokenBackend)
	assert.Equal(t, "bvd_tok_static", loadVaultSecretForTest(t, "host", "token"))
	assert.Empty(t, store.Profiles["host"].IdentityID)
	assert.Empty(t, store.Profiles["host"].Audience)

	// Updating only --url preserves existing auth and default status.
	code, _, stderr = runProfileCLI(t, "auth", "profile", "set", "host", "--url", "https://updated.example.com")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	store, err = loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, "host", store.DefaultProfile)
	assert.Equal(t, "https://updated.example.com", store.Profiles["host"].URL)
	assert.Empty(t, store.Profiles["host"].Token)
	assert.Equal(t, string(credstore.BackendFile), store.Profiles["host"].TokenBackend)
	assert.Equal(t, "bvd_tok_static", loadVaultSecretForTest(t, "host", "token"))
}

func TestAuthProfileSetRejectsConflictingAndInvalidAuthFlags(t *testing.T) {
	isolateProfileEnv(t)

	// Seed an existing profile so we can prove failed commands do not mutate it.
	code, _, stderr := runProfileCLI(
		t,
		"auth", "profile", "set", "work",
		"--url", "https://boveda.example.com",
		"--client-id", "cid-keep",
		"--client-secret", "bvd_cs_keep",
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	cases := []struct {
		name        string
		args        []string
		wantMessage string
	}{
		{
			name:        "token-file with client-secret",
			args:        []string{"auth", "profile", "set", "work", "--token-file", "/run/boveda/tok", "--client-secret", "bvd_cs_other"},
			wantMessage: "conflicting authentication flags",
		},
		{
			name:        "token-file with client-id",
			args:        []string{"auth", "profile", "set", "work", "--token-file", "/run/boveda/tok", "--client-id", "cid-other"},
			wantMessage: "conflicting authentication flags",
		},
		{
			name:        "token-file with client-id and client-secret",
			args:        []string{"auth", "profile", "set", "work", "--token-file", "/run/boveda/tok", "--client-id", "cid-other", "--client-secret", "bvd_cs_other"},
			wantMessage: "conflicting authentication flags",
		},
		{
			name:        "token-file with token",
			args:        []string{"auth", "profile", "set", "work", "--token-file", "/run/boveda/tok", "--token", "bvd_tok_x"},
			wantMessage: "conflicting authentication flags",
		},
		{
			name:        "token-file with identity-id",
			args:        []string{"auth", "profile", "set", "work", "--token-file", "/run/boveda/tok", "--identity-id", "ci"},
			wantMessage: "conflicting authentication flags",
		},
		{
			name:        "token-file with audience",
			args:        []string{"auth", "profile", "set", "work", "--token-file", "/run/boveda/tok", "--audience", "https://boveda.example.com"},
			wantMessage: "conflicting authentication flags",
		},
		{
			name:        "token with client-secret",
			args:        []string{"auth", "profile", "set", "work", "--token", "bvd_tok_x", "--client-secret", "bvd_cs_other"},
			wantMessage: "conflicting authentication flags",
		},
		{
			name:        "client-id with identity-id",
			args:        []string{"auth", "profile", "set", "work", "--client-id", "cid-other", "--identity-id", "ci"},
			wantMessage: "conflicting authentication flags",
		},
		{
			name:        "empty token-file rejected",
			args:        []string{"auth", "profile", "set", "work", "--token-file", ""},
			wantMessage: "--token-file cannot be empty",
		},
		{
			name:        "empty token rejected",
			args:        []string{"auth", "profile", "set", "work", "--token", "   "},
			wantMessage: "--token cannot be empty",
		},
		{
			name:        "empty client-id rejected",
			args:        []string{"auth", "profile", "set", "work", "--client-id", ""},
			wantMessage: "--client-id cannot be empty",
		},
		{
			name:        "empty client-secret rejected",
			args:        []string{"auth", "profile", "set", "work", "--client-secret", ""},
			wantMessage: "--client-secret cannot be empty",
		},
		{
			name:        "empty identity-id rejected",
			args:        []string{"auth", "profile", "set", "work", "--identity-id", ""},
			wantMessage: "--identity-id cannot be empty",
		},
		{
			name:        "audience without oidc profile rejected",
			args:        []string{"auth", "profile", "set", "work", "--audience", "https://boveda.example.com"},
			wantMessage: "--audience requires --identity-id",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runProfileCLI(t, tc.args...)
			assert.Equal(t, exitCodeUsage, code, "stdout=%s stderr=%s", stdout, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, tc.wantMessage)

			// Verify existing profile was not modified.
			store, err := loadProfileStore()
			require.NoError(t, err)
			assert.Equal(t, "cid-keep", store.Profiles["work"].ClientID)
			assert.Empty(t, store.Profiles["work"].ClientSecret)
			assert.Equal(t, string(credstore.BackendFile), store.Profiles["work"].ClientSecretBackend)
			assert.Equal(t, "bvd_cs_keep", loadVaultSecretForTest(t, "work", "client_secret"))
			assert.Empty(t, store.Profiles["work"].TokenFile)
		})
	}
}

func TestAuthProfileListSurfacesLegacyMixedCredentials(t *testing.T) {
	isolateProfileEnv(t)

	// Simulate a legacy profiles.json written before #64 with both token_file and client_secret.
	legacyStore := profileStore{
		DefaultProfile: "legacy",
		Profiles: map[string]clientProfile{
			"clean": {
				Name:      "clean",
				URL:       "https://boveda.example.com",
				TokenFile: "/run/boveda/clean-token",
			},
			"legacy": {
				Name:         "legacy",
				URL:          "https://boveda.example.com",
				TokenFile:    "/run/boveda/legacy-token",
				ClientID:     "cid-legacy",
				ClientSecret: "bvd_cs_leaked_never_print",
			},
			"dangling-secret": {
				Name:         "dangling-secret",
				URL:          "https://boveda.example.com",
				TokenFile:    "/run/boveda/dangling-token",
				ClientSecret: "bvd_cs_dangling_never_print",
			},
		},
	}
	require.NoError(t, saveProfileStore(legacyStore))

	// Human-readable list must flag mixed auth in the table and warn on stderr without printing secrets.
	code, stdout, stderr := runProfileCLI(t, "auth", "profile", "list")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.NotContains(t, stdout, "bvd_cs_leaked_never_print")
	assert.NotContains(t, stderr, "bvd_cs_leaked_never_print")
	assert.NotContains(t, stdout, "bvd_cs_dangling_never_print")
	assert.NotContains(t, stderr, "bvd_cs_dangling_never_print")
	assert.Contains(t, stdout, "token-file:/run/boveda/clean-token")
	assert.Contains(t, stdout, "token-file:/run/boveda/legacy-token [multiple auth methods: token-file, universal]")
	assert.Contains(t, stdout, "token-file:/run/boveda/dangling-token [multiple auth methods: token-file, universal]")
	assert.Contains(t, stderr, `warning: profile "legacy"`)
	assert.Contains(t, stderr, `warning: profile "dangling-secret"`)
	assert.NotContains(t, stderr, `profile "clean"`)

	// JSON list must keep existing fields intact and include warnings only on mixed profiles.
	code, stdout, stderr = runProfileCLI(t, "auth", "profile", "list", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)
	assert.NotContains(t, stdout, "bvd_cs_leaked_never_print")

	var payload struct {
		DefaultProfile string           `json:"default_profile"`
		Profiles       []map[string]any `json:"profiles"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &payload))
	assert.Equal(t, "legacy", payload.DefaultProfile)
	require.Len(t, payload.Profiles, 3)

	byName := make(map[string]map[string]any, len(payload.Profiles))
	for _, entry := range payload.Profiles {
		byName[entry["name"].(string)] = entry
	}

	assert.NotContains(t, byName["clean"], "warnings")
	assert.Equal(t, "/run/boveda/legacy-token", byName["legacy"]["token_file"])
	assert.Equal(t, "cid-legacy", byName["legacy"]["client_id"])
	assert.Equal(t, true, byName["legacy"]["has_client_secret"])
	assert.Equal(t, true, byName["legacy"]["default"])
	legacyWarnings, ok := byName["legacy"]["warnings"].([]any)
	require.True(t, ok, "expected warnings on legacy mixed profile")
	assert.NotEmpty(t, legacyWarnings)

	danglingWarnings, ok := byName["dangling-secret"]["warnings"].([]any)
	require.True(t, ok, "expected warnings on dangling-secret profile")
	assert.NotEmpty(t, danglingWarnings)

	// Re-running auth profile set --token-file clears the legacy client_id/client_secret and warning.
	code, _, stderr = runProfileCLI(
		t,
		"auth", "profile", "set", "legacy",
		"--token-file", "/run/boveda/legacy-token",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)

	code, stdout, stderr = runProfileCLI(t, "auth", "profile", "list", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	var afterRemediation struct {
		DefaultProfile string           `json:"default_profile"`
		Profiles       []map[string]any `json:"profiles"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &afterRemediation))
	foundLegacy := false
	for _, entry := range afterRemediation.Profiles {
		if entry["name"] == "legacy" {
			foundLegacy = true
			assert.Equal(t, true, entry["default"])
			assert.Equal(t, "/run/boveda/legacy-token", entry["token_file"])
			assert.NotContains(t, entry, "client_id")
			assert.NotContains(t, entry, "has_client_secret")
			assert.NotContains(t, entry, "warnings")
		}
	}
	assert.True(t, foundLegacy)
	// Updating only --url on a legacy mixed profile preserves fields and still surfaces the warning.
	code, stdout, stderr = runProfileCLI(
		t,
		"auth", "profile", "set", "dangling-secret",
		"--url", "https://updated.example.com",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, `Saved profile "dangling-secret"`)
	assert.Contains(t, stderr, `warning: profile "dangling-secret"`)
}

func TestAuthProfileBrokerMigrationEndToEnd(t *testing.T) {
	harness := newTestHarness(t)

	// Create a Universal Auth identity and mint a client secret.
	harness.mustAdmin(
		"",
		"identity", "create", "broker-host",
		"--id", "broker-host",
		"--auth-type", "universal",
		"--network", "any",
		"--json",
	)
	secretOut := harness.mustAdmin("", "identity", "secret", "create", "broker-host", "--description", "host", "--stdout", "--json")
	var minted client.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal([]byte(secretOut), &minted))

	// Configure a default Universal Auth profile and confirm whoami works.
	code, _, stderr := harness.run(
		"",
		"auth", "profile", "set", "broker-host",
		"--url", harness.workloadURL,
		"--client-id", minted.ClientID,
		"--client-secret", minted.ClientSecret,
		"--default",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	code, whoamiOut, stderr := harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, whoamiOut, `"broker-host"`)

	// Run boveda agent --once to populate the rotating token sink.
	agentDir := t.TempDir()
	sinkPath := filepath.Join(agentDir, "broker-host-token")
	agentConfigPath := filepath.Join(agentDir, "agent.yaml")
	agentYAML := "url: " + harness.workloadURL + "\n" +
		"client_id: " + minted.ClientID + "\n" +
		"client_secret: " + minted.ClientSecret + "\n" +
		"sink_path: " + sinkPath + "\n"
	require.NoError(t, os.WriteFile(agentConfigPath, []byte(agentYAML), 0o600))

	code, _, stderr = harness.run("", "agent", "--config", agentConfigPath, "--once", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Repoint the existing default profile to the token sink.
	code, _, stderr = harness.run(
		"",
		"auth", "profile", "set", "broker-host",
		"--url", harness.workloadURL,
		"--token-file", sinkPath,
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	// Confirm the client secret is gone from disk while default profile whoami still succeeds via the token sink.
	store, err := loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, "broker-host", store.DefaultProfile)
	assert.Equal(t, sinkPath, store.Profiles["broker-host"].TokenFile)
	assert.Empty(t, store.Profiles["broker-host"].ClientID)
	assert.Empty(t, store.Profiles["broker-host"].ClientSecret)

	code, whoamiOut, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, whoamiOut, `"broker-host"`)
}

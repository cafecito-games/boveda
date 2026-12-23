// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/server"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

func (h *testHarness) runAdminTTY(stdin string, args ...string) (int, string, string) {
	h.t.Helper()
	var stdout, stderr bytes.Buffer
	app := newCLIApp(strings.NewReader(stdin), &stdout, &stderr)
	app.isTerminalWriter = func(io.Writer) bool { return true }
	fullArgs := append([]string{"--url", h.adminURL, "--token", h.bootstrapToken}, args...)
	code := app.execute(context.Background(), fullArgs)
	return code, stdout.String(), stderr.String()
}

func TestIdentityProvisionJSONAndLogin(t *testing.T) {
	harness := newTestHarness(t)
	harness.mustAdmin("", "project", "create", "uzirctl", "--env", "prod", "--json")

	before := time.Now().UTC()
	code, stdout, stderr := harness.runAdmin(
		"",
		"identity", "provision",
		"--name", "boveda-ios-test",
		"--secret-ttl", "24h",
		"--network", "any",
		"--allow", "uzirctl:prod:/**=list,read",
		"--stdout",
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	assert.Empty(t, stderr)

	// Verify exact JSON key set matches the iOS enrollment contract.
	var rawMap map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(stdout), &rawMap), "stdout:\n%s", stdout)
	assert.Len(t, rawMap, 6)
	for _, key := range []string{"v", "url", "identity_id", "client_id", "client_secret", "name"} {
		assert.Contains(t, rawMap, key)
	}
	assert.JSONEq(t, "1", string(rawMap["v"]))

	var payload enrollmentPayload
	require.NoError(t, json.Unmarshal([]byte(stdout), &payload))
	assert.Equal(t, 1, payload.Version)
	assert.Equal(t, "https://boveda.test.local", payload.URL)
	assert.Equal(t, "boveda-ios-test", payload.IdentityID)
	assert.Equal(t, "boveda-ios-test", payload.ClientID)
	assert.Equal(t, "boveda-ios-test", payload.Name)
	assert.True(t, strings.HasPrefix(payload.ClientSecret, "bvd_sec_"), "unexpected client secret %q", payload.ClientSecret)

	// Verify the identity and expiring client secret were persisted on the server.
	identityOut := harness.mustAdmin("", "identity", "get", payload.IdentityID, "--json")
	var identity client.Identity
	require.NoError(t, json.Unmarshal([]byte(identityOut), &identity))
	assert.Equal(t, "boveda-ios-test", identity.Name)
	assert.Equal(t, client.AuthTypeUniversal, identity.AuthType)
	assert.Equal(t, client.NetworkScopeAny, identity.NetworkScope)
	assert.False(t, identity.IsAdmin)
	require.Len(t, identity.Policies, 1)
	require.Len(t, identity.ClientSecrets, 1)
	require.NotNil(t, identity.ClientSecrets[0].ExpiresAt)
	expectedExpiry := before.Add(24 * time.Hour)
	assert.WithinDuration(t, expectedExpiry, *identity.ClientSecrets[0].ExpiresAt, time.Minute)

	// Verify the provisioned credential can log in against the workload listener.
	code, rawToken, loginStderr := harness.run(
		"",
		"--url", harness.workloadURL,
		"auth", "login",
		"--universal",
		"--client-id", payload.ClientID,
		"--client-secret", payload.ClientSecret,
		"--raw",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", loginStderr)
	assert.True(t, strings.HasPrefix(strings.TrimSpace(rawToken), "bvd_tok_"), "unexpected token %q", rawToken)
}

func TestIdentityProvisionQR(t *testing.T) {
	harness := newTestHarness(t)

	workDir := t.TempDir()
	t.Chdir(workDir)

	before := time.Now().UTC()
	code, stdout, stderr := harness.runAdminTTY(
		"",
		"identity", "provision", "boveda-ios-iphone",
		"--secret-ttl", "15m",
		"--public-url", "https://vault.example.ts.net/",
		"--qr",
	)
	require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)

	// Stdout must contain a valid, non-empty Unicode half-block QR code and no plaintext secret.
	assert.NotEmpty(t, stdout)
	assert.NotContains(t, stdout, "bvd_sec_")
	assert.True(t, strings.ContainsAny(stdout, "█▀▄"), "expected Unicode half-block characters in QR output")

	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	require.GreaterOrEqual(t, len(lines), 10, "expected multi-line QR code")
	expectedWidth := utf8.RuneCountInString(lines[0])
	assert.GreaterOrEqual(t, expectedWidth, 21)
	for _, line := range lines {
		assert.Equal(t, expectedWidth, utf8.RuneCountInString(line), "QR lines must have uniform width")
		for _, ch := range line {
			assert.Contains(t, []rune{'█', '▀', '▄', ' '}, ch, "unexpected rune %q in QR output", ch)
		}
	}

	// Stderr must carry a prominent screenshot/sharing warning, accurate credential
	// expiration metadata, and never print the secret.
	assert.Contains(t, stderr, "WARNING:")
	assert.Contains(t, strings.ToLower(stderr), "screenshot")
	assert.Contains(t, stderr, "https://vault.example.ts.net")
	assert.Contains(t, stderr, "credential expires ")
	assert.Contains(t, stderr, "re-enrolled")
	assert.NotContains(t, strings.ToLower(stderr), "unscanned")
	assert.NotContains(t, stderr, "bvd_sec_")

	// Terminal-only: no files may be created in the working directory.
	entries, err := os.ReadDir(workDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "provision --qr must not write any files")

	// Identity and expiring client secret exist on the server.
	identityOut := harness.mustAdmin("", "identity", "get", "boveda-ios-iphone", "--json")
	var identity client.Identity
	require.NoError(t, json.Unmarshal([]byte(identityOut), &identity))
	require.Len(t, identity.ClientSecrets, 1)
	require.NotNil(t, identity.ClientSecrets[0].ExpiresAt)
	assert.WithinDuration(t, before.Add(15*time.Minute), *identity.ClientSecrets[0].ExpiresAt, time.Minute)
}

func TestIdentityProvisionQRWithoutSecretTTL(t *testing.T) {
	harness := newTestHarness(t)

	code, stdout, stderr := harness.runAdminTTY(
		"",
		"identity", "provision", "boveda-ios-persistent",
		"--public-url", "https://vault.example.ts.net/",
		"--qr",
	)
	require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)

	assert.NotEmpty(t, stdout)
	assert.NotContains(t, stdout, "bvd_sec_")
	assert.Contains(t, stderr, "no expiration; pass --secret-ttl to expire this device's credential, after which the device must be re-enrolled")
	assert.NotContains(t, strings.ToLower(stderr), "unscanned")
	assert.NotContains(t, stderr, "bvd_sec_")

	identityOut := harness.mustAdmin("", "identity", "get", "boveda-ios-persistent", "--json")
	var identity client.Identity
	require.NoError(t, json.Unmarshal([]byte(identityOut), &identity))
	require.Len(t, identity.ClientSecrets, 1)
	assert.Nil(t, identity.ClientSecrets[0].ExpiresAt)
}

func TestIdentityProvisionExplicitStdoutTextOutput(t *testing.T) {
	harness := newTestHarness(t)

	code, stdout, stderr := harness.runAdmin(
		"",
		"identity", "provision",
		"--name", "boveda-ios-ipad",
		"--secret-ttl", "7d",
		"--stdout",
	)
	require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	assert.Empty(t, stderr)
	assert.Contains(t, stdout, "Identity ID:   boveda-ios-ipad")
	assert.Contains(t, stdout, "URL:           https://boveda.test.local")
	assert.Contains(t, stdout, "Client Secret: bvd_sec_")
	assert.Contains(t, stdout, "Expires At:")
}

func TestIdentityProvisionValidationErrors(t *testing.T) {
	harness := newTestHarness(t)

	testCases := []struct {
		name          string
		args          []string
		tty           bool
		wantErrSubstr string
	}{
		{
			name:          "missing destination",
			args:          []string{"identity", "provision", "phone-a"},
			wantErrSubstr: "credential output destination is required",
		},
		{
			name:          "json alone does not enable stdout",
			args:          []string{"identity", "provision", "phone-a", "--json"},
			wantErrSubstr: "credential output destination is required",
		},
		{
			name:          "redirected qr rejected",
			args:          []string{"identity", "provision", "phone-a", "--qr"},
			wantErrSubstr: "--qr requires an interactive terminal",
		},
		{
			name:          "missing name",
			args:          []string{"identity", "provision", "--qr"},
			tty:           true,
			wantErrSubstr: "device identity name is required",
		},
		{
			name:          "conflicting positional and flag name",
			args:          []string{"identity", "provision", "phone-a", "--name", "phone-b", "--stdout"},
			wantErrSubstr: "conflicting identity names",
		},
		{
			name:          "qr combined with json",
			args:          []string{"identity", "provision", "phone-a", "--qr", "--json"},
			tty:           true,
			wantErrSubstr: "--qr and --json cannot be combined",
		},
		{
			name:          "invalid secret-ttl",
			args:          []string{"identity", "provision", "phone-a", "--secret-ttl", "not-a-duration", "--stdout"},
			wantErrSubstr: "invalid --secret-ttl",
		},
		{
			name:          "zero secret-ttl",
			args:          []string{"identity", "provision", "phone-a", "--secret-ttl", "0s", "--stdout"},
			wantErrSubstr: "duration must be positive",
		},
		{
			name:          "negative secret-ttl",
			args:          []string{"identity", "provision", "phone-a", "--secret-ttl", "-5m", "--stdout"},
			wantErrSubstr: "invalid --secret-ttl",
		},
		{
			name:          "negative token-ttl",
			args:          []string{"identity", "provision", "phone-a", "--token-ttl", "-1m", "--stdout"},
			wantErrSubstr: "--token-ttl and --max-ttl must be non-negative",
		},
		{
			name:          "invalid allow policy",
			args:          []string{"identity", "provision", "phone-a", "--allow", "bad-spec", "--stdout"},
			wantErrSubstr: "invalid --allow",
		},
		{
			name:          "invalid public-url non-loopback http",
			args:          []string{"identity", "provision", "phone-a", "--public-url", "http://example.com", "--stdout"},
			wantErrSubstr: "enrollment server URL must use HTTPS or loopback HTTP",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			var code int
			var stdout, stderr string
			if testCase.tty {
				code, stdout, stderr = harness.runAdminTTY("", testCase.args...)
			} else {
				code, stdout, stderr = harness.runAdmin("", testCase.args...)
			}
			assert.Equal(t, exitCodeUsage, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, testCase.wantErrSubstr)
		})
	}
}

func TestEnrollmentPayloadAndDescribeSchema(t *testing.T) {
	payload := enrollmentPayload{
		Version:      enrollmentPayloadVersion,
		URL:          "https://boveda.example.ts.net",
		IdentityID:   "boveda-ios-phone",
		ClientID:     "boveda-ios-phone",
		ClientSecret: "bvd_sec_example123",
		Name:         "boveda-ios-phone",
	}

	encoded, err := encodeEnrollmentPayload(payload)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "\n")

	var decoded enrollmentPayload
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	assert.Equal(t, payload, decoded)

	rendered, err := renderTerminalQR(string(encoded))
	require.NoError(t, err)
	assert.NotEmpty(t, rendered)
	assert.True(t, strings.ContainsAny(rendered, "█▀▄"))

	// Verify describe --json exposes protected and sensitive output modes for all three credential commands.
	harness := newTestHarness(t)
	code, stdout, stderr := harness.run("", "describe", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	var schema describeSchema
	require.NoError(t, json.Unmarshal([]byte(stdout), &schema))

	findCommand := func(targetPath string) *commandSchema {
		var walk func(commands []commandSchema) *commandSchema
		walk = func(commands []commandSchema) *commandSchema {
			for index := range commands {
				if commands[index].Path == targetPath {
					return &commands[index]
				}
				if found := walk(commands[index].Subcommands); found != nil {
					return found
				}
			}
			return nil
		}
		return walk(schema.Commands)
	}

	provisionCmd := findCommand("identity provision")
	require.NotNil(t, provisionCmd, "expected `identity provision` in describe schema")
	assert.Equal(t, []string{"out-file", "save-profile"}, provisionCmd.ProtectedModes)
	assert.Equal(t, []string{"stdout", "qr"}, provisionCmd.SensitiveModes)
	assert.Equal(t, []string{"qr"}, provisionCmd.TerminalOnlyModes)

	var flagNames []string
	var secretTTLFlag *flagSchema
	for index := range provisionCmd.Flags {
		flag := provisionCmd.Flags[index]
		flagNames = append(flagNames, flag.Name)
		if flag.Name == "secret-ttl" {
			secretTTLFlag = &provisionCmd.Flags[index]
		}
	}
	assert.Contains(t, flagNames, "out-file")
	assert.Contains(t, flagNames, "save-profile")
	assert.Contains(t, flagNames, "stdout")
	assert.Contains(t, flagNames, "qr")

	secretCreateCmd := findCommand("identity secret create")
	require.NotNil(t, secretCreateCmd, "expected `identity secret create` in describe schema")
	assert.Equal(t, []string{"out-file", "save-profile"}, secretCreateCmd.ProtectedModes)
	assert.Equal(t, []string{"stdout"}, secretCreateCmd.SensitiveModes)
	assert.Empty(t, secretCreateCmd.TerminalOnlyModes)

	authLoginCmd := findCommand("auth login")
	require.NotNil(t, authLoginCmd, "expected `auth login` in describe schema")
	assert.Equal(t, []string{"out-file", "save-profile"}, authLoginCmd.ProtectedModes)
	assert.Equal(t, []string{"stdout", "raw"}, authLoginCmd.SensitiveModes)
	assert.Empty(t, authLoginCmd.TerminalOnlyModes)

	require.NotNil(t, secretTTLFlag, "expected --secret-ttl flag in describe schema")
	assert.Contains(t, secretTTLFlag.Usage, "minted client secret")
	assert.Contains(t, secretTTLFlag.Usage, "re-enrolled")
	assert.NotContains(t, strings.ToLower(secretTTLFlag.Usage), "unscanned")
	assert.NotContains(t, secretTTLFlag.Usage, "15m")

	// Verify --help output matches the accurate --secret-ttl guidance.
	code, helpOut, helpErr := harness.run("", "identity", "provision", "--help")
	require.Equal(t, exitCodeOK, code, "stderr=%s", helpErr)
	assert.Contains(t, helpOut, secretTTLFlag.Usage)
	assert.NotContains(t, strings.ToLower(helpOut), "unscanned")
}

func TestIdentityProvisionEnrollmentURLResolution(t *testing.T) {
	t.Run("fails fast without creating identity when both public-url flag and server public_url are empty", func(t *testing.T) {
		harness := newTestHarnessWithoutPublicURL(t)

		code, stdout, stderr := harness.runAdmin("", "identity", "provision", "boveda-ios-orphan", "--stdout", "--json")
		assert.Equal(t, exitCodeUsage, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "--public-url")

		// Verify no identity was created before URL resolution failed.
		listOut := harness.mustAdmin("", "identity", "list", "--json")
		var listed client.ListIdentitiesResponse
		require.NoError(t, json.Unmarshal([]byte(listOut), &listed))
		assert.Empty(t, listed.Identities, "failed URL resolution must not leave behind an identity")
	})

	t.Run("explicit --public-url succeeds when server public_url is empty", func(t *testing.T) {
		harness := newTestHarnessWithoutPublicURL(t)

		code, stdout, stderr := harness.runAdmin(
			"",
			"identity", "provision", "boveda-ios-explicit",
			"--public-url", "https://override.example.ts.net/",
			"--stdout",
			"--json",
		)
		require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
		assert.Empty(t, stderr)

		var payload enrollmentPayload
		require.NoError(t, json.Unmarshal([]byte(stdout), &payload))
		assert.Equal(t, "https://override.example.ts.net", payload.URL)
		assert.Equal(t, "boveda-ios-explicit", payload.IdentityID)
	})

	t.Run("explicit --public-url overrides configured server public_url", func(t *testing.T) {
		harness := newTestHarness(t)

		code, stdout, stderr := harness.runAdmin(
			"",
			"identity", "provision", "boveda-ios-override",
			"--public-url", "https://custom.example.ts.net/",
			"--stdout",
			"--json",
		)
		require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
		assert.Empty(t, stderr)

		var payload enrollmentPayload
		require.NoError(t, json.Unmarshal([]byte(stdout), &payload))
		assert.Equal(t, "https://custom.example.ts.net", payload.URL)
	})
}

func newTestHarnessWithoutPublicURL(t *testing.T) *testHarness {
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
	bootstrapToken := "bvd_adm_test_bootstrap_token_no_public_url"

	cfg := config.Config{
		Server: config.ServerConfig{
			WorkloadListen:       "127.0.0.1:0",
			AdminListen:          "127.0.0.1:0",
			PublicURL:            "",
			AllowAdminOnWorkload: false,
			RateLimitPerMin:      10000,
			DefaultVersionLimit:  25,
		},
		Storage: config.StorageConfig{
			Driver: "memory",
			Prefix: "cli-test-no-public-url",
			KEK:    hex.EncodeToString(kekBytes),
			KEKID:  "kek-v1",
		},
		Auth: config.AuthConfig{
			BootstrapAdminToken: bootstrapToken,
			DefaultTokenTTL:     15 * time.Minute,
			DefaultMaxTTL:       2 * time.Hour,
		},
		Audit: config.AuditConfig{
			RingSize:       500,
			FlushInterval:  time.Hour,
			FlushBatchSize: 500,
		},
	}

	store := storage.NewMemoryStore("cli-test-no-public-url")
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

	adminServer := httptest.NewServer(srv.AdminHandler())
	workloadServer := httptest.NewServer(srv.WorkloadHandler())
	t.Cleanup(func() {
		workloadServer.Close()
		adminServer.Close()
	})

	return &testHarness{
		t:              t,
		adminURL:       adminServer.URL,
		workloadURL:    workloadServer.URL,
		bootstrapToken: bootstrapToken,
		vaultEngine:    vaultEngine,
	}
}

func TestAuthEnrollProvisionedCredential(t *testing.T) {
	harness := newTestHarness(t)
	filePath := filepath.Join(newPrivateTempDir(t), "enrollment.json")
	receiptOut := harness.mustAdmin("", "identity", "provision", "workstation",
		"--public-url", harness.adminURL, "--out-file", filePath, "--json")

	enrollmentBytes, err := os.ReadFile(filePath)
	require.NoError(t, err)
	var payload enrollmentPayload
	require.NoError(t, json.Unmarshal(enrollmentBytes, &payload))
	assert.NotContains(t, receiptOut, payload.ClientSecret)

	code, stdout, stderr := harness.run("", "auth", "enroll", "--from-file", filePath, "--json")
	require.Equal(t, exitCodeOK, code, "%s", stderr)
	assert.NotContains(t, stdout, payload.ClientSecret)
	assert.Empty(t, stderr)

	code, stdout, stderr = harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "%s", stderr)
	var caller client.WhoAmIResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &caller))
	assert.Equal(t, payload.IdentityID, caller.IdentityID)
	assert.Equal(t, "admin", caller.Listener)

	payload.URL = harness.workloadURL
	rejected, err := json.Marshal(payload)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filePath, rejected, 0o600))
	code, stdout, stderr = harness.run("", "auth", "enroll", "--from-file", filePath,
		"--name", "rejected", "--default", "--json")
	require.Equal(t, exitCodeAuth, code, "%s", stderr)
	assert.Empty(t, stdout)
	assert.NotContains(t, stderr, payload.ClientSecret)
	store, err := loadProfileStore()
	require.NoError(t, err)
	assert.Equal(t, payload.IdentityID, store.DefaultProfile)
	assert.NotContains(t, store.Profiles, "rejected")
}

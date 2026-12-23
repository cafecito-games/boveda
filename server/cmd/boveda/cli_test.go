// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/importer"
	"github.com/cafecito-games/boveda/server/internal/server"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

type testHarness struct {
	t              *testing.T
	adminURL       string
	workloadURL    string
	bootstrapToken string
	vaultEngine    *vault.Vault
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()

	// Isolate profile store and environment variables from the host machine.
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
	bootstrapToken := "bvd_adm_test_bootstrap_token_1234567890"

	cfg := config.Config{
		Server: config.ServerConfig{
			WorkloadListen:       "127.0.0.1:0",
			AdminListen:          "127.0.0.1:0",
			PublicURL:            "https://boveda.test.local",
			AllowAdminOnWorkload: false,
			RateLimitPerMin:      10000,
			DefaultVersionLimit:  25,
		},
		Storage: config.StorageConfig{
			Driver: "memory",
			Prefix: "cli-test",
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

	store := storage.NewMemoryStore("cli-test")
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

func (h *testHarness) run(stdin string, args ...string) (int, string, string) {
	h.t.Helper()
	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func (h *testHarness) runAdmin(stdin string, args ...string) (int, string, string) {
	h.t.Helper()
	fullArgs := append([]string{"--url", h.adminURL, "--token", h.bootstrapToken}, args...)
	return h.run(stdin, fullArgs...)
}

func (h *testHarness) mustAdmin(stdin string, args ...string) string {
	h.t.Helper()
	code, stdout, stderr := h.runAdmin(stdin, args...)
	require.Equal(h.t, exitCodeOK, code, "command %v failed\nstdout:\n%s\nstderr:\n%s", args, stdout, stderr)
	return stdout
}

func TestVersionAndDescribeJSON(t *testing.T) {
	harness := newTestHarness(t)

	code, stdout, stderr := harness.run("", "version", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)
	var versionOut versionPayload
	require.NoError(t, json.Unmarshal([]byte(stdout), &versionOut), "stdout:\n%s", stdout)
	assert.NotEmpty(t, versionOut.Version)
	assert.NotEmpty(t, versionOut.GoVersion)

	code, stdout, stderr = harness.run("", "describe", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)
	schema, err := DecodeAndValidateDescribeSchema([]byte(stdout))
	require.NoError(t, err, "stdout:\n%s", stdout)
	assert.Equal(t, "boveda", schema.Name)
	assert.Equal(t, SecuritySchemaVersion, schema.SecuritySchemaVersion)
	assert.Equal(t, exitCodeAuth, schema.ExitCodes["unauthorized"])
	assert.Equal(t, exitCodeNotFound, schema.ExitCodes["not_found"])
	assert.GreaterOrEqual(t, len(schema.Commands), 10)
	assert.GreaterOrEqual(t, len(schema.GlobalFlags), 5)
	assert.Equal(t, "auth whoami", schema.CommandAliases["whoami"])
	assert.Equal(t, "auth profile remove", schema.CommandAliases["auth profile rm"])
	assert.Equal(t, "auth profile remove", schema.CommandAliases["auth profile delete"])
	assert.Contains(t, schema.InternalCobraHelpers, "help")
	assert.Contains(t, schema.InternalCobraHelpers, "completion")

	// Preserve plain text mode output and exit code.
	code, textOut, textErr := harness.run("", "describe")
	require.Equal(t, exitCodeOK, code, "stderr=%s", textErr)
	assert.Empty(t, textErr)
	assert.Contains(t, textOut, "Run `boveda describe --json` for the complete machine-readable schema.")
	assert.Contains(t, textOut, "Commands:")
}

func TestInitCommandCreatesMasterKeyAndValidConfig(t *testing.T) {
	harness := newTestHarness(t)
	initDir := t.TempDir()

	code, stdout, stderr := harness.run(
		"",
		"init",
		"--dir", initDir,
		"--public-url", "https://boveda.example.org",
		"--driver", "file",
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	var result initResult
	require.NoError(t, json.Unmarshal([]byte(stdout), &result), "stdout:\n%s", stdout)
	assert.True(t, strings.HasPrefix(result.BootstrapAdminToken, "bvd_adm_"), "unexpected bootstrap token %q", result.BootstrapAdminToken)

	kekInfo, err := os.Stat(result.KEKFile)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o400), kekInfo.Mode().Perm())
	}

	loadedConfig, err := config.Load(result.ConfigFile)
	require.NoError(t, err)
	kekBytes, err := loadedConfig.ResolveKEK()
	require.NoError(t, err)
	assert.Len(t, kekBytes, crypto.KeySize)

	// Refuses to overwrite without --force.
	code, _, _ = harness.run("", "init", "--dir", initDir, "--driver", "file")
	assert.Equal(t, exitCodeFailure, code)
}

func TestProjectFolderAndSecretLifecycle(t *testing.T) {
	harness := newTestHarness(t)

	// Create project and folder.
	projectOut := harness.mustAdmin("", "project", "create", "uzirctl", "--display-name", "Uzir Infra", "--env", "prod,dev", "--json")
	var project client.Project
	require.NoError(t, json.Unmarshal([]byte(projectOut), &project))
	assert.Equal(t, "uzirctl", project.Slug)

	harness.mustAdmin("", "folder", "create", "--project", "uzirctl", "--env", "prod", "/deploy", "--json")

	// Set exact UTF-8 bytes with trailing spaces and newline via stdin (preserved without --trim-newline).
	exactText := "secret-value-with-spaces   \n"
	harness.mustAdmin(exactText, "secret", "set", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--stdin", "--notes", "v1 exact", "EXACT_KEY", "--json")

	// Update to v2 with --trim-newline so we can test versions & rollback.
	harness.mustAdmin("trimmed-v2\n", "secret", "set", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--stdin", "--trim-newline", "--notes", "v2 trimmed", "EXACT_KEY", "--json")

	// Binary --from-file exact bytes.
	binaryPayload := []byte{0x00, 0x01, 0x02, 0xff, 0xfe, '\n', 'B', 'I', 'N', 0x00}
	binarySource := filepath.Join(t.TempDir(), "payload.bin")
	require.NoError(t, os.WriteFile(binarySource, binaryPayload, 0o600))
	harness.mustAdmin("", "secret", "set", "--project", "uzirctl", "--env", "prod", "--path", "/keys", "--from-file", binarySource, "RAW_BIN", "--json")

	// --base64 encodes exact raw bytes without newline truncation.
	harness.mustAdmin("", "secret", "set", "--project", "uzirctl", "--env", "prod", "--path", "/keys", "--from-file", binarySource, "--base64", "B64_BIN", "--json")

	// Verify secret list --json omits secret values by default!
	listOut := harness.mustAdmin("", "secret", "list", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--json")
	assert.NotContains(t, listOut, "trimmed-v2")
	assert.NotContains(t, listOut, "secret-value-with-spaces")
	var listed client.ListSecretsResponse
	require.NoError(t, json.Unmarshal([]byte(listOut), &listed))
	require.Len(t, listed.Secrets, 1)
	assert.Empty(t, listed.Secrets[0].Value)
	assert.False(t, listed.Secrets[0].HasValue)

	// Verify secret get --out-file writes exact binary bytes with 0600 and never prints secret to stdout.
	outDir := t.TempDir()
	binaryOut := filepath.Join(outDir, "restored.bin")
	getOut := harness.mustAdmin("", "secret", "get", "--project", "uzirctl", "--env", "prod", "--path", "/keys", "--out-file", binaryOut, "--mode", "0600", "RAW_BIN", "--json")
	assert.NotContains(t, getOut, base64.StdEncoding.EncodeToString(binaryPayload))
	gotBinary, err := os.ReadFile(binaryOut)
	require.NoError(t, err)
	assert.Equal(t, binaryPayload, gotBinary)
	outInfo, err := os.Stat(binaryOut)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), outInfo.Mode().Perm())
	}

	// Verify --base64 stored exact standard base64 string.
	b64Raw := harness.mustAdmin("", "secret", "get", "--project", "uzirctl", "--env", "prod", "--path", "/keys", "--raw", "B64_BIN")
	wantB64 := base64.StdEncoding.EncodeToString(binaryPayload)
	assert.Equal(t, wantB64, b64Raw)

	// Verify git-tracked refusal for --out-file.
	gitDir := t.TempDir()
	trackedFile := filepath.Join(gitDir, "tracked.txt")
	require.NoError(t, os.WriteFile(trackedFile, []byte("original"), 0o600))
	if err := exec.Command("git", "-C", gitDir, "init", "-q").Run(); err == nil {
		if err := exec.Command("git", "-C", gitDir, "add", "tracked.txt").Run(); err == nil {
			code, _, stderr := harness.runAdmin("", "secret", "get", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--out-file", trackedFile, "EXACT_KEY")
			assert.NotEqual(t, exitCodeOK, code)
			assert.Contains(t, stderr, "tracked by git")
		}
	}

	// Verify secret versions & rollback to v1 restores exact bytes including trailing spaces and newline.
	versionsOut := harness.mustAdmin("", "secret", "versions", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "EXACT_KEY", "--json")
	var versionsResp client.ListSecretVersionsResponse
	require.NoError(t, json.Unmarshal([]byte(versionsOut), &versionsResp))
	assert.Equal(t, 2, versionsResp.CurrentVersion)
	assert.Len(t, versionsResp.Versions, 2)

	harness.mustAdmin("", "secret", "rollback", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--to", "1", "--notes", "restore v1", "EXACT_KEY", "--json")
	rolledBack := harness.mustAdmin("", "secret", "get", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--raw", "EXACT_KEY")
	assert.Equal(t, exactText, rolledBack)
}

func TestIdentityOIDCPolicyUniversalAuthAndProfiles(t *testing.T) {
	harness := newTestHarness(t)
	harness.mustAdmin("", "project", "create", "uzirctl", "--env", "prod", "--json")

	// Declarative apply via stdin (create, then idempotent update).
	manifest := `
id: uzir-ci
name: uzir-ci
description: Read-only CI
auth_type: oidc
network_scope: any
token_ttl_seconds: 3600
max_ttl_seconds: 7200
oidc:
  provider: github
  repo: cafecito-games/uzir
  refs:
    - main
  environments:
    - production
    - infrastructure-plan
  audience: https://boveda.test.local
policies:
  - effect: allow
    projects: ["uzirctl"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["list", "read"]
  - effect: deny
    projects: ["uzirctl"]
    environments: ["prod"]
    paths: ["/uziredit/**"]
    actions: ["*"]
`
	applyOut1 := harness.mustAdmin(manifest, "identity", "apply", "-f", "-", "--json")
	var applyResult1 applyIdentityResult
	require.NoError(t, json.Unmarshal([]byte(applyOut1), &applyResult1))
	assert.Equal(t, "created", applyResult1.Action)
	assert.Equal(t, "uzir-ci", applyResult1.Identity.ID)

	applyOut2 := harness.mustAdmin(manifest, "identity", "apply", "-f", "-", "--json")
	var applyResult2 applyIdentityResult
	require.NoError(t, json.Unmarshal([]byte(applyOut2), &applyResult2))
	assert.Equal(t, "updated", applyResult2.Action)

	// Preset create-github-oidc.
	ghOut := harness.mustAdmin(
		"",
		"identity", "create-github-oidc", "release-ci",
		"--id", "release-ci",
		"--repo", "cafecito-games/boveda",
		"--ref", "main",
		"--allow", "uzirctl:prod:/deploy/**=list,read",
		"--json",
	)
	var ghResult githubOIDCCreateResult
	require.NoError(t, json.Unmarshal([]byte(ghOut), &ghResult))
	assert.Equal(t, "release-ci", ghResult.Identity.ID)
	assert.Contains(t, ghResult.Snippet, "id-token: write")

	// OIDC simulation: PASS and FAIL.
	passOut := harness.mustAdmin(
		"",
		"identity", "oidc", "test", "uzir-ci",
		"--repo", "cafecito-games/uzir",
		"--ref", "refs/heads/main",
		"--env", "infrastructure-plan",
		"--json",
	)
	var passSim client.OIDCSimulateResponse
	require.NoError(t, json.Unmarshal([]byte(passOut), &passSim))
	assert.True(t, passSim.Allowed)

	failOut := harness.mustAdmin(
		"",
		"identity", "oidc", "test", "uzir-ci",
		"--repo", "evil/fork",
		"--ref", "refs/pull/1/merge",
		"--json",
	)
	var failSim client.OIDCSimulateResponse
	require.NoError(t, json.Unmarshal([]byte(failOut), &failSim))
	assert.False(t, failSim.Allowed)

	// Policy check: ALLOW /deploy/token, DENY /uziredit/signing_key.
	allowCheckOut := harness.mustAdmin(
		"",
		"identity", "policy", "check",
		"--identity", "uzir-ci",
		"--action", "read",
		"--project", "uzirctl",
		"--env", "prod",
		"--path", "/deploy/token",
		"--listener", "workload",
		"--json",
	)
	var allowCheck client.PolicyCheckResponse
	require.NoError(t, json.Unmarshal([]byte(allowCheckOut), &allowCheck))
	assert.True(t, allowCheck.Allowed)

	denyCheckOut := harness.mustAdmin(
		"",
		"identity", "policy", "check",
		"--identity", "uzir-ci",
		"--action", "read",
		"--project", "uzirctl",
		"--env", "prod",
		"--path", "/uziredit/signing_key",
		"--listener", "workload",
		"--json",
	)
	var denyCheck client.PolicyCheckResponse
	require.NoError(t, json.Unmarshal([]byte(denyCheckOut), &denyCheck))
	assert.False(t, denyCheck.Allowed)

	// Snippet generation.
	actionSnippetOut := harness.mustAdmin("", "identity", "snippet", "uzir-ci")
	assert.Contains(t, actionSnippetOut, "uses: cafecito-games/boveda/action@action/v1")
	assert.Contains(t, actionSnippetOut, "id-token: write")
	assert.Contains(t, actionSnippetOut, "uzir-ci")

	cliSnippetOut := harness.mustAdmin("", "identity", "snippet", "uzir-ci", "--format", "github-actions-cli")
	assert.Contains(t, cliSnippetOut, "boveda auth login --oidc")
	assert.Contains(t, cliSnippetOut, "uzir-ci")

	snippetOut := harness.mustAdmin("", "identity", "snippet", "uzir-ci", "--format", "github-actions-curl")
	assert.Contains(t, snippetOut, "/v1/auth/oidc/login")
	assert.Contains(t, snippetOut, "uzir-ci")

	// Universal Auth identity + secret create + auth login --universal --raw + auth whoami --json.
	harness.mustAdmin(
		"",
		"identity", "create", "agent-box",
		"--id", "agent-box",
		"--auth-type", "universal",
		"--network", "any",
		"--allow", "uzirctl:prod:/**=list,read",
		"--json",
	)
	secretOut := harness.mustAdmin("", "identity", "secret", "create", "agent-box", "--description", "ci test", "--expires-in", "24h", "--stdout", "--json")
	var minted client.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal([]byte(secretOut), &minted))

	code, rawTokenOut, stderr := harness.run(
		"",
		"--url", harness.workloadURL,
		"auth", "login",
		"--universal",
		"--client-id", minted.ClientID,
		"--client-secret", minted.ClientSecret,
		"--raw",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	accessToken := strings.TrimSpace(rawTokenOut)
	assert.True(t, strings.HasPrefix(accessToken, "bvd_tok_"), "unexpected raw token %q", accessToken)

	code, whoamiOut, stderr := harness.run("", "--url", harness.workloadURL, "--token", accessToken, "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	var whoami client.WhoAmIResponse
	require.NoError(t, json.Unmarshal([]byte(whoamiOut), &whoami))
	assert.Equal(t, "agent-box", whoami.IdentityID)
	assert.Equal(t, client.ListenerWorkload, whoami.Listener)

	// Profile set + use + precedence test (profile works without explicit --url/--token).
	code, _, stderr = harness.run("", "auth", "profile", "set", "box", "--url", harness.workloadURL, "--token", accessToken, "--default")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	code, profileWhoAmI, stderr := harness.run("", "auth", "whoami", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, profileWhoAmI, `"agent-box"`)

	// Broker agent --once writes token sink atomically.
	agentDir := t.TempDir()
	sinkPath := filepath.Join(agentDir, "agent-token")
	agentConfigPath := filepath.Join(agentDir, "agent.yaml")
	agentYAML := "url: " + harness.workloadURL + "\n" +
		"client_id: " + minted.ClientID + "\n" +
		"client_secret: " + minted.ClientSecret + "\n" +
		"sink_path: " + sinkPath + "\n"
	require.NoError(t, os.WriteFile(agentConfigPath, []byte(agentYAML), 0o600))
	code, agentOut, stderr := harness.run("", "agent", "--config", agentConfigPath, "--once", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, agentOut, `"agent-box"`)
	sinkData, err := os.ReadFile(sinkPath)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(strings.TrimSpace(string(sinkData)), "bvd_tok_"), "unexpected token sink content: %q", string(sinkData))

	// Revoke token and verify it is rejected with exit code 3.
	code, _, stderr = harness.run("", "--url", harness.workloadURL, "--token", accessToken, "auth", "revoke", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	code, _, _ = harness.run("", "--url", harness.workloadURL, "--token", accessToken, "auth", "whoami")
	assert.Equal(t, exitCodeAuth, code)
}

func TestExportAndRunCommands(t *testing.T) {
	harness := newTestHarness(t)

	harness.mustAdmin("", "project", "create", "uzir-agents", "--env", "dev", "--json")
	harness.mustAdmin("", "secret", "set", "--project", "uzir-agents", "--env", "dev", "--path", "/client", "--value", "https://auth.dev.uzir.net", "AUTH__BASE_URL", "--json")
	harness.mustAdmin("", "secret", "set", "--project", "uzir-agents", "--env", "dev", "--path", "/client", "--value", "hello world", "APP__GREETING", "--json")

	// Export INI with --key-transform lower-slash and --merge-file preserving machine-local keys & other sections.
	tempDir := t.TempDir()
	cfgPath := filepath.Join(tempDir, "uzir.local.cfg")
	initialLocal := `[uzir]
# machine-local overrides
dev/capture_fixture=true
auth/base_url=https://stale.example.com

[editor]
theme=dark
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(initialLocal), 0o600))

	exportMeta := harness.mustAdmin(
		"",
		"export",
		"--project", "uzir-agents",
		"--env", "dev",
		"--path", "/client",
		"--format", "ini",
		"--section", "uzir",
		"--key-transform", "lower-slash",
		"--merge-file", cfgPath,
		"--out-file", cfgPath,
		"--mode", "0600",
		"--json",
	)
	assert.NotContains(t, exportMeta, "https://auth.dev.uzir.net")

	mergedBytes, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	mergedText := string(mergedBytes)
	for _, want := range []string{
		"[uzir]",
		"dev/capture_fixture=true",
		"auth/base_url=https://auth.dev.uzir.net",
		"app/greeting=hello world",
		"[editor]",
		"theme=dark",
	} {
		assert.Contains(t, mergedText, want)
	}
	assert.NotContains(t, mergedText, "stale.example.com")

	// Export dotenv.
	dotenvOut := harness.mustAdmin("", "export", "--project", "uzir-agents", "--env", "dev", "--path", "/client", "--format", "dotenv")
	assert.Contains(t, dotenvOut, "AUTH__BASE_URL=https://auth.dev.uzir.net\n")
	assert.Contains(t, dotenvOut, "APP__GREETING=\"hello world\"\n")

	// Export shell.
	shellOut := harness.mustAdmin("", "export", "--project", "uzir-agents", "--env", "dev", "--path", "/client", "--format", "shell")
	assert.Contains(t, shellOut, "export AUTH__BASE_URL='https://auth.dev.uzir.net'\n")

	// Export JSON.
	jsonOut := harness.mustAdmin("", "export", "--project", "uzir-agents", "--env", "dev", "--path", "/client", "--format", "json")
	var exportedMap map[string]string
	require.NoError(t, json.Unmarshal([]byte(jsonOut), &exportedMap))
	assert.Equal(t, "https://auth.dev.uzir.net", exportedMap["AUTH__BASE_URL"])

	// boveda run injects secrets into subprocess environment and propagates child exit code.
	if runtime.GOOS != "windows" {
		runOut := harness.mustAdmin(
			"",
			"run",
			"--project", "uzir-agents",
			"--env", "dev",
			"--path", "/client",
			"--prefix", "BVD_",
			"--",
			"sh", "-c", "printf '%s|%s' \"$BVD_AUTH__BASE_URL\" \"$BVD_APP__GREETING\"",
		)
		assert.Equal(t, "https://auth.dev.uzir.net|hello world", runOut)

		exitCode, _, _ := harness.runAdmin(
			"",
			"run",
			"--project", "uzir-agents",
			"--env", "dev",
			"--path", "/client",
			"--",
			"sh", "-c", "exit 7",
		)
		assert.Equal(t, 7, exitCode)
	}
}

func TestUnsafeSecretNamesAreNotInjectedAsEnvironmentKeys(t *testing.T) {
	harness := newTestHarness(t)

	harness.mustAdmin("", "project", "create", "envsafety", "--env", "dev", "--json")
	for name, value := range map[string]string{
		"LD_PRELOAD":     "/tmp/evil.so",
		"SAFE_TOKEN":     "ok",
		"SPLIT=SECOND":   "injected",
		"BAD;echo pwned": "injected",
	} {
		harness.mustAdmin("", "secret", "set",
			"--project", "envsafety", "--env", "dev", "--path", "/",
			"--value", value, name, "--json",
		)
	}

	// `boveda run` must refuse rather than hand a loader control variable to the child.
	code, _, stderr := harness.runAdmin("", "run",
		"--project", "envsafety", "--env", "dev", "--path", "/",
		"--", "sh", "-c", "true",
	)
	assert.NotEqual(t, exitCodeOK, code, "run must refuse unsafe environment names")
	assert.Contains(t, stderr, "not a valid identifier")

	// Shell export is sourced by an operator's shell, so an unquotable name must not
	// reach the output at all.
	code, stdout, stderr := harness.runAdmin("", "export",
		"--project", "envsafety", "--env", "dev", "--path", "/", "--format", "shell",
	)
	assert.NotEqual(t, exitCodeOK, code, "shell export must refuse unsafe environment names")
	assert.NotContains(t, stdout, "echo pwned")
	assert.Contains(t, stderr, "not a valid identifier")

	code, _, stderr = harness.runAdmin("", "export",
		"--project", "envsafety", "--env", "dev", "--path", "/", "--format", "dotenv",
	)
	assert.NotEqual(t, exitCodeOK, code, "dotenv export must refuse unsafe environment names")
	assert.Contains(t, stderr, "not a valid identifier")

	// INI rejects a name that would be re-read as a shorter key.
	code, _, stderr = harness.runAdmin("", "export",
		"--project", "envsafety", "--env", "dev", "--path", "/", "--format", "ini", "--section", "app",
	)
	assert.NotEqual(t, exitCodeOK, code, "ini export must refuse keys containing \"=\"")
	assert.Contains(t, stderr, "changes how the line is parsed")

	// JSON keys are quoted by the encoder, so that format stays usable.
	jsonOut := harness.mustAdmin("", "export",
		"--project", "envsafety", "--env", "dev", "--path", "/", "--format", "json",
	)
	var exported map[string]string
	require.NoError(t, json.Unmarshal([]byte(jsonOut), &exported))
	assert.Equal(t, "/tmp/evil.so", exported["LD_PRELOAD"])

	// With only syntactically valid names left, the deny list is what blocks LD_PRELOAD,
	// and the explicit override lets a deliberate operator through.
	harness.mustAdmin("", "secret", "delete", "--project", "envsafety", "--env", "dev", "--path", "/", "SPLIT=SECOND", "--json")
	harness.mustAdmin("", "secret", "delete", "--project", "envsafety", "--env", "dev", "--path", "/", "BAD;echo pwned", "--json")

	code, _, stderr = harness.runAdmin("", "run",
		"--project", "envsafety", "--env", "dev", "--path", "/",
		"--", "sh", "-c", "true",
	)
	assert.NotEqual(t, exitCodeOK, code, "LD_PRELOAD must be denied by default")
	assert.Contains(t, stderr, "dynamic loading")

	if runtime.GOOS != "windows" {
		runOut := harness.mustAdmin("", "run",
			"--project", "envsafety", "--env", "dev", "--path", "/",
			"--allow-unsafe-env-names",
			"--", "sh", "-c", "printf '%s|%s' \"$LD_PRELOAD\" \"$SAFE_TOKEN\"",
		)
		assert.Equal(t, "/tmp/evil.so|ok", runOut)
	}

	// A prefix never rescues an invalid name, and it cannot make an unsafe one safe.
	code, _, stderr = harness.runAdmin("", "run",
		"--project", "envsafety", "--env", "dev", "--path", "/",
		"--prefix", "BVD-",
		"--", "sh", "-c", "true",
	)
	assert.NotEqual(t, exitCodeOK, code, "an invalid prefix must be rejected")
	assert.Contains(t, stderr, "not a valid identifier")
}

func TestRecursiveSecretNameCollisionIsRejected(t *testing.T) {
	harness := newTestHarness(t)

	harness.mustAdmin("", "project", "create", "collide", "--env", "dev", "--json")
	harness.mustAdmin("", "folder", "create", "--project", "collide", "--env", "dev", "/one", "--json")
	harness.mustAdmin("", "folder", "create", "--project", "collide", "--env", "dev", "/two", "--json")
	harness.mustAdmin("", "secret", "set", "--project", "collide", "--env", "dev", "--path", "/one", "--value", "first", "TOKEN", "--json")
	harness.mustAdmin("", "secret", "set", "--project", "collide", "--env", "dev", "--path", "/two", "--value", "second", "TOKEN", "--json")

	// Two folders holding the same name would silently collapse into one variable, so
	// the ambiguity is reported instead of resolved arbitrarily.
	code, _, stderr := harness.runAdmin("", "run",
		"--project", "collide", "--env", "dev", "--path", "/", "--recursive",
		"--", "sh", "-c", "true",
	)
	assert.NotEqual(t, exitCodeOK, code)
	assert.Contains(t, stderr, "more than one secret")
}

func TestAuditAdminBackupRestoreRekeyAndImport(t *testing.T) {
	harness := newTestHarness(t)

	harness.mustAdmin("", "project", "create", "ops", "--env", "prod", "--json")
	harness.mustAdmin("", "secret", "set", "--project", "ops", "--env", "prod", "--path", "/", "--value", "precious-secret", "API_KEY", "--json")

	// Audit list.
	auditOut := harness.mustAdmin("", "audit", "list", "--project", "ops", "--limit", "50", "--json")
	var auditResp client.ListAuditResponse
	require.NoError(t, json.Unmarshal([]byte(auditOut), &auditResp))
	assert.NotEmpty(t, auditResp.Events)

	// Admin status.
	statusOut := harness.mustAdmin("", "admin", "status", "--json")
	var status client.VaultStatusResponse
	require.NoError(t, json.Unmarshal([]byte(statusOut), &status))
	assert.Equal(t, "kek-v1", status.ActiveKEKID)
	assert.Equal(t, 1, status.ProjectCount)
	assert.Equal(t, 1, status.SecretCount)

	// Admin backup -> delete secret -> admin restore -> secret is back.
	backupPath := filepath.Join(t.TempDir(), "vault.backup.enc")
	harness.mustAdmin("", "admin", "backup", "--out-file", backupPath, "--json")

	harness.mustAdmin("", "secret", "delete", "--project", "ops", "--env", "prod", "--path", "/", "API_KEY", "--json")
	code, _, _ := harness.runAdmin("", "secret", "get", "--project", "ops", "--env", "prod", "--path", "/", "API_KEY")
	assert.Equal(t, exitCodeNotFound, code)

	harness.mustAdmin("", "admin", "restore", "--from-file", backupPath, "--json")
	restoredValue := harness.mustAdmin("", "secret", "get", "--project", "ops", "--env", "prod", "--path", "/", "--raw", "API_KEY")
	assert.Equal(t, "precious-secret", restoredValue)

	// Admin rekey --generate --kek-id kek-v2 --rewrap-all.
	rekeyOut := harness.mustAdmin("", "admin", "rekey", "--generate", "--kek-id", "kek-v2", "--rewrap-all", "--json")
	var rekeyResp adminRekeyResult
	require.NoError(t, json.Unmarshal([]byte(rekeyOut), &rekeyResp))
	assert.Equal(t, "kek-v1", rekeyResp.PreviousKEKID)
	assert.Equal(t, "kek-v2", rekeyResp.ActiveKEKID)
	assert.Len(t, rekeyResp.GeneratedKEK, 64)

	// Verify secret still decrypts cleanly after rekey + rewrap-all.
	afterRekey := harness.mustAdmin("", "secret", "get", "--project", "ops", "--env", "prod", "--path", "/", "--raw", "API_KEY")
	assert.Equal(t, "precious-secret", afterRekey)

	// Infisical import end-to-end against mock Infisical API.
	infisicalServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/api/v2/folders":
			if request.URL.Query().Get("path") == "/" {
				_, _ = writer.Write([]byte(`{"folders":[{"id":"f1","name":"deploy"}]}`))
				return
			}
			_, _ = writer.Write([]byte(`{"folders":[]}`))
		case "/api/v4/secrets":
			if request.URL.Query().Get("secretPath") == "/deploy" {
				_, _ = writer.Write([]byte(`{"secrets":[{"secretKey":"TOKEN","secretValue":"migrated-val ","secretComment":"exact trailing space"}]}`))
				return
			}
			_, _ = writer.Write([]byte(`{"secrets":[]}`))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer infisicalServer.Close()

	importOut := harness.mustAdmin(
		"",
		"import", "infisical",
		"--host", infisicalServer.URL,
		"--infisical-token", "inf-tok",
		"--source-project", "inf-proj-1",
		"--target-project", "migrated",
		"--env", "prod",
		"--verify",
		"--json",
	)
	var report importer.ImportReport
	require.NoError(t, json.Unmarshal([]byte(importOut), &report))
	assert.Equal(t, 1, report.SecretsWritten)
	assert.Equal(t, 1, report.SecretsVerified)

	migratedVal := harness.mustAdmin("", "secret", "get", "--project", "migrated", "--env", "prod", "--path", "/deploy", "--raw", "TOKEN")
	assert.Equal(t, "migrated-val ", migratedVal)
}

func TestExitCodes(t *testing.T) {
	harness := newTestHarness(t)

	// Exit code 0: success.
	code, _, _ := harness.run("", "version")
	assert.Equal(t, exitCodeOK, code)

	// Exit code 2: usage/flag error.
	code, _, _ = harness.run("", "secret", "get")
	assert.Equal(t, exitCodeUsage, code)
	code, _, _ = harness.run("", "--log-level", "invalid", "version")
	assert.Equal(t, exitCodeUsage, code)

	// Exit code 3: unauthorized / forbidden.
	code, _, _ = harness.run("", "--url", harness.adminURL, "--token", "bad-token", "admin", "status")
	assert.Equal(t, exitCodeAuth, code)
	code, _, _ = harness.run("", "--url", harness.adminURL, "admin", "status")
	assert.Equal(t, exitCodeAuth, code)

	// Exit code 4: not found (both missing resource and admin route on workload listener).
	code, _, _ = harness.runAdmin("", "project", "get", "does-not-exist")
	assert.Equal(t, exitCodeNotFound, code)
	code, _, _ = harness.run("", "--url", harness.workloadURL, "--token", harness.bootstrapToken, "admin", "status")
	assert.Equal(t, exitCodeNotFound, code)
}

func TestCLIProfileScopeDefaults(t *testing.T) {
	harness := newTestHarness(t)
	harness.mustAdmin("", "project", "create", "example", "--env", "dev,staging")
	for _, profile := range []string{"work", "other"} {
		code, _, stderr := harness.run("", "auth", "profile", "set", profile,
			"--url", harness.adminURL, "--token", harness.bootstrapToken)
		require.Equal(t, exitCodeOK, code, "%s", stderr)
	}
	code, _, stderr := harness.run("", "auth", "profile", "use", "work")
	require.Equal(t, exitCodeOK, code, "%s", stderr)

	configPath, err := userConfigPath("config.yaml")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(configPath, []byte("profiles:\n  work:\n    project: example\n    env: dev\n  other:\n    project: example\n    env: staging\n"), 0o600))

	for _, test := range []struct {
		name       string
		envProfile string
		flags      []string
		want       string
	}{
		{name: "saved default", want: "dev"},
		{name: "environment-selected profile", envProfile: "other", want: "staging"},
		{name: "explicit profile wins", envProfile: "other", flags: []string{"--profile", "work"}, want: "dev"},
		{name: "explicit environment wins", flags: []string{"--env", "staging"}, want: "staging"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(envBovedaProfile, test.envProfile)
			args := append([]string{"secret", "set", "FROM_CONFIG", "--stdin", "--json"}, test.flags...)
			code, stdout, stderr := harness.run("value", args...)
			require.Equal(t, exitCodeOK, code, "%s", stderr)
			var result struct {
				Project     string `json:"project"`
				Environment string `json:"environment"`
			}
			require.NoError(t, json.Unmarshal([]byte(stdout), &result))
			assert.Equal(t, "example", result.Project)
			assert.Equal(t, test.want, result.Environment)
		})
	}

	code, _, stderr = harness.run("", "secret", "list", "--env=")
	require.Equal(t, exitCodeUsage, code)
	assert.Contains(t, stderr, "--project and --env are required")

	require.NoError(t, os.WriteFile(configPath, []byte("profiles:\n  work:\n    environment: dev\n"), 0o600))
	code, _, stderr = harness.run("", "secret", "list")
	require.Equal(t, exitCodeUsage, code)
	assert.Contains(t, stderr, "config.yaml")
	assert.Contains(t, stderr, "field environment not found")

	code, _, stderr = harness.run("", "secret", "list", "--project", "example", "--env", "dev")
	require.Equal(t, exitCodeOK, code, "%s", stderr)
}

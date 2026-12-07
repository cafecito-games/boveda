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

	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/internal/crypto"
	"github.com/cafecito-games/boveda/internal/importer"
	"github.com/cafecito-games/boveda/internal/server"
	"github.com/cafecito-games/boveda/internal/storage"
	"github.com/cafecito-games/boveda/internal/vault"
	"github.com/cafecito-games/boveda/pkg/client"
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

	kekBytes, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate test KEK: %v", err)
	}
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
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}

	srv, err := server.New(vaultEngine, cfg, nil)
	if err != nil {
		_ = vaultEngine.Close(context.Background())
		t.Fatalf("create server: %v", err)
	}

	adminServer := httptest.NewServer(srv.AdminHandler())
	workloadServer := httptest.NewServer(srv.WorkloadHandler())

	t.Cleanup(func() {
		workloadServer.Close()
		adminServer.Close()
		_ = vaultEngine.Close(context.Background())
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
	if code != exitCodeOK {
		h.t.Fatalf("command %v failed with exit=%d\nstdout:\n%s\nstderr:\n%s", args, code, stdout, stderr)
	}
	return stdout
}

func TestVersionAndDescribeJSON(t *testing.T) {
	harness := newTestHarness(t)

	code, stdout, stderr := harness.run("", "version", "--json")
	if code != exitCodeOK {
		t.Fatalf("version --json exit=%d stderr=%s", code, stderr)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr for version --json, got %q", stderr)
	}
	var versionOut versionPayload
	if err := json.Unmarshal([]byte(stdout), &versionOut); err != nil {
		t.Fatalf("decode version json: %v\n%s", err, stdout)
	}
	if versionOut.Version == "" || versionOut.GoVersion == "" {
		t.Fatalf("unexpected version payload: %+v", versionOut)
	}

	code, stdout, stderr = harness.run("", "describe", "--json")
	if code != exitCodeOK {
		t.Fatalf("describe --json exit=%d stderr=%s", code, stderr)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr for describe --json, got %q", stderr)
	}
	var schema describeSchema
	if err := json.Unmarshal([]byte(stdout), &schema); err != nil {
		t.Fatalf("decode describe json: %v\n%s", err, stdout)
	}
	if schema.Name != "boveda" {
		t.Fatalf("expected schema.name=boveda, got %q", schema.Name)
	}
	if schema.ExitCodes["unauthorized"] != exitCodeAuth || schema.ExitCodes["not_found"] != exitCodeNotFound {
		t.Fatalf("unexpected exit codes: %+v", schema.ExitCodes)
	}
	if len(schema.Commands) < 10 || len(schema.GlobalFlags) < 5 {
		t.Fatalf("incomplete describe schema: commands=%d global_flags=%d", len(schema.Commands), len(schema.GlobalFlags))
	}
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
	if code != exitCodeOK {
		t.Fatalf("init exit=%d stderr=%s", code, stderr)
	}

	var result initResult
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("decode init json: %v\n%s", err, stdout)
	}
	if !strings.HasPrefix(result.BootstrapAdminToken, "bvd_adm_") {
		t.Fatalf("unexpected bootstrap token %q", result.BootstrapAdminToken)
	}

	kekInfo, err := os.Stat(result.KEKFile)
	if err != nil {
		t.Fatalf("stat master.kek: %v", err)
	}
	if runtime.GOOS != "windows" && kekInfo.Mode().Perm() != 0o400 {
		t.Fatalf("expected master.kek mode 0400, got %04o", kekInfo.Mode().Perm())
	}

	loadedConfig, err := config.Load(result.ConfigFile)
	if err != nil {
		t.Fatalf("config.Load on generated boveda.yaml failed: %v", err)
	}
	kekBytes, err := loadedConfig.ResolveKEK()
	if err != nil || len(kekBytes) != crypto.KeySize {
		t.Fatalf("ResolveKEK failed: len=%d err=%v", len(kekBytes), err)
	}

	// Refuses to overwrite without --force.
	code, _, _ = harness.run("", "init", "--dir", initDir, "--driver", "file")
	if code != exitCodeFailure {
		t.Fatalf("expected failure when overwriting without --force, got exit=%d", code)
	}
}

func TestProjectFolderAndSecretLifecycle(t *testing.T) {
	harness := newTestHarness(t)

	// Create project and folder.
	projectOut := harness.mustAdmin("", "project", "create", "uzirctl", "--display-name", "Uzir Infra", "--env", "prod,dev", "--json")
	var project client.Project
	if err := json.Unmarshal([]byte(projectOut), &project); err != nil {
		t.Fatalf("decode project json: %v", err)
	}
	if project.Slug != "uzirctl" {
		t.Fatalf("unexpected project slug: %+v", project)
	}

	harness.mustAdmin("", "folder", "create", "--project", "uzirctl", "--env", "prod", "/deploy", "--json")

	// Set exact UTF-8 bytes with trailing spaces and newline via stdin (preserved without --trim-newline).
	exactText := "secret-value-with-spaces   \n"
	harness.mustAdmin(exactText, "secret", "set", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--stdin", "--notes", "v1 exact", "EXACT_KEY", "--json")

	// Update to v2 with --trim-newline so we can test versions & rollback.
	harness.mustAdmin("trimmed-v2\n", "secret", "set", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--stdin", "--trim-newline", "--notes", "v2 trimmed", "EXACT_KEY", "--json")

	// Binary --from-file exact bytes.
	binaryPayload := []byte{0x00, 0x01, 0x02, 0xff, 0xfe, '\n', 'B', 'I', 'N', 0x00}
	binarySource := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(binarySource, binaryPayload, 0o600); err != nil {
		t.Fatalf("write binary source: %v", err)
	}
	harness.mustAdmin("", "secret", "set", "--project", "uzirctl", "--env", "prod", "--path", "/keys", "--from-file", binarySource, "RAW_BIN", "--json")

	// --base64 encodes exact raw bytes without newline truncation.
	harness.mustAdmin("", "secret", "set", "--project", "uzirctl", "--env", "prod", "--path", "/keys", "--from-file", binarySource, "--base64", "B64_BIN", "--json")

	// Verify secret list --json omits secret values by default!
	listOut := harness.mustAdmin("", "secret", "list", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--json")
	if strings.Contains(listOut, "trimmed-v2") || strings.Contains(listOut, "secret-value-with-spaces") {
		t.Fatalf("secret list leaked values without --reveal:\n%s", listOut)
	}
	var listed client.ListSecretsResponse
	if err := json.Unmarshal([]byte(listOut), &listed); err != nil {
		t.Fatalf("decode list secrets: %v", err)
	}
	if len(listed.Secrets) != 1 || listed.Secrets[0].Value != "" || listed.Secrets[0].HasValue {
		t.Fatalf("unexpected listed secret metadata: %+v", listed.Secrets)
	}

	// Verify secret get --out-file writes exact binary bytes with 0600 and never prints secret to stdout.
	outDir := t.TempDir()
	binaryOut := filepath.Join(outDir, "restored.bin")
	getOut := harness.mustAdmin("", "secret", "get", "--project", "uzirctl", "--env", "prod", "--path", "/keys", "--out-file", binaryOut, "--mode", "0600", "RAW_BIN", "--json")
	if strings.Contains(getOut, base64.StdEncoding.EncodeToString(binaryPayload)) {
		t.Fatalf("secret get --out-file leaked secret value to stdout:\n%s", getOut)
	}
	gotBinary, err := os.ReadFile(binaryOut)
	if err != nil {
		t.Fatalf("read restored binary: %v", err)
	}
	if !bytes.Equal(gotBinary, binaryPayload) {
		t.Fatalf("binary mismatch: got %x want %x", gotBinary, binaryPayload)
	}
	outInfo, err := os.Stat(binaryOut)
	if err != nil {
		t.Fatalf("stat output file: %v", err)
	}
	if runtime.GOOS != "windows" && outInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %04o", outInfo.Mode().Perm())
	}

	// Verify --base64 stored exact standard base64 string.
	b64Raw := harness.mustAdmin("", "secret", "get", "--project", "uzirctl", "--env", "prod", "--path", "/keys", "--raw", "B64_BIN")
	wantB64 := base64.StdEncoding.EncodeToString(binaryPayload)
	if b64Raw != wantB64 {
		t.Fatalf("--base64 mismatch: got %q want %q", b64Raw, wantB64)
	}

	// Verify git-tracked refusal for --out-file.
	gitDir := t.TempDir()
	trackedFile := filepath.Join(gitDir, "tracked.txt")
	if err := os.WriteFile(trackedFile, []byte("original"), 0o600); err != nil {
		t.Fatalf("write tracked file: %v", err)
	}
	if err := exec.Command("git", "-C", gitDir, "init", "-q").Run(); err == nil {
		if err := exec.Command("git", "-C", gitDir, "add", "tracked.txt").Run(); err == nil {
			code, _, stderr := harness.runAdmin("", "secret", "get", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--out-file", trackedFile, "EXACT_KEY")
			if code == exitCodeOK || !strings.Contains(stderr, "tracked by git") {
				t.Fatalf("expected git-tracked refusal, got exit=%d stderr=%q", code, stderr)
			}
		}
	}

	// Verify secret versions & rollback to v1 restores exact bytes including trailing spaces and newline.
	versionsOut := harness.mustAdmin("", "secret", "versions", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "EXACT_KEY", "--json")
	var versionsResp client.ListSecretVersionsResponse
	if err := json.Unmarshal([]byte(versionsOut), &versionsResp); err != nil {
		t.Fatalf("decode versions: %v", err)
	}
	if versionsResp.CurrentVersion != 2 || len(versionsResp.Versions) != 2 {
		t.Fatalf("unexpected versions response: %+v", versionsResp)
	}

	harness.mustAdmin("", "secret", "rollback", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--to", "1", "--notes", "restore v1", "EXACT_KEY", "--json")
	rolledBack := harness.mustAdmin("", "secret", "get", "--project", "uzirctl", "--env", "prod", "--path", "/deploy", "--raw", "EXACT_KEY")
	if rolledBack != exactText {
		t.Fatalf("rollback value mismatch: got %q want %q", rolledBack, exactText)
	}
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
	if err := json.Unmarshal([]byte(applyOut1), &applyResult1); err != nil {
		t.Fatalf("decode apply result: %v", err)
	}
	if applyResult1.Action != "created" || applyResult1.Identity.ID != "uzir-ci" {
		t.Fatalf("unexpected first apply result: %+v", applyResult1)
	}

	applyOut2 := harness.mustAdmin(manifest, "identity", "apply", "-f", "-", "--json")
	var applyResult2 applyIdentityResult
	if err := json.Unmarshal([]byte(applyOut2), &applyResult2); err != nil {
		t.Fatalf("decode second apply result: %v", err)
	}
	if applyResult2.Action != "updated" {
		t.Fatalf("expected second apply to update, got %+v", applyResult2)
	}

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
	if err := json.Unmarshal([]byte(ghOut), &ghResult); err != nil {
		t.Fatalf("decode create-github-oidc: %v", err)
	}
	if ghResult.Identity.ID != "release-ci" || !strings.Contains(ghResult.Snippet, "id-token: write") {
		t.Fatalf("unexpected create-github-oidc result: %+v", ghResult)
	}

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
	if err := json.Unmarshal([]byte(passOut), &passSim); err != nil {
		t.Fatalf("decode oidc test pass: %v", err)
	}
	if !passSim.Allowed {
		t.Fatalf("expected OIDC simulation to pass, got %+v", passSim)
	}

	failOut := harness.mustAdmin(
		"",
		"identity", "oidc", "test", "uzir-ci",
		"--repo", "evil/fork",
		"--ref", "refs/pull/1/merge",
		"--json",
	)
	var failSim client.OIDCSimulateResponse
	if err := json.Unmarshal([]byte(failOut), &failSim); err != nil {
		t.Fatalf("decode oidc test fail: %v", err)
	}
	if failSim.Allowed {
		t.Fatalf("expected OIDC simulation to fail, got %+v", failSim)
	}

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
	if err := json.Unmarshal([]byte(allowCheckOut), &allowCheck); err != nil {
		t.Fatalf("decode policy check allow: %v", err)
	}
	if !allowCheck.Allowed {
		t.Fatalf("expected /deploy/token read to be allowed: %+v", allowCheck)
	}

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
	if err := json.Unmarshal([]byte(denyCheckOut), &denyCheck); err != nil {
		t.Fatalf("decode policy check deny: %v", err)
	}
	if denyCheck.Allowed {
		t.Fatalf("expected /uziredit/signing_key read to be denied: %+v", denyCheck)
	}

	// Snippet generation.
	snippetOut := harness.mustAdmin("", "identity", "snippet", "uzir-ci", "--format", "github-actions-curl")
	if !strings.Contains(snippetOut, "/v1/auth/oidc/login") || !strings.Contains(snippetOut, "uzir-ci") {
		t.Fatalf("unexpected curl snippet:\n%s", snippetOut)
	}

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
	secretOut := harness.mustAdmin("", "identity", "secret", "create", "agent-box", "--description", "ci test", "--expires-in", "24h", "--json")
	var minted client.CreateClientSecretResponse
	if err := json.Unmarshal([]byte(secretOut), &minted); err != nil {
		t.Fatalf("decode client secret: %v", err)
	}

	code, rawTokenOut, stderr := harness.run(
		"",
		"--url", harness.workloadURL,
		"auth", "login",
		"--universal",
		"--client-id", minted.ClientID,
		"--client-secret", minted.ClientSecret,
		"--raw",
	)
	if code != exitCodeOK {
		t.Fatalf("auth login --raw exit=%d stderr=%s", code, stderr)
	}
	accessToken := strings.TrimSpace(rawTokenOut)
	if !strings.HasPrefix(accessToken, "bvd_tok_") {
		t.Fatalf("unexpected raw token %q", accessToken)
	}

	code, whoamiOut, stderr := harness.run("", "--url", harness.workloadURL, "--token", accessToken, "auth", "whoami", "--json")
	if code != exitCodeOK {
		t.Fatalf("auth whoami exit=%d stderr=%s", code, stderr)
	}
	var whoami client.WhoAmIResponse
	if err := json.Unmarshal([]byte(whoamiOut), &whoami); err != nil {
		t.Fatalf("decode whoami: %v", err)
	}
	if whoami.IdentityID != "agent-box" || whoami.Listener != client.ListenerWorkload {
		t.Fatalf("unexpected whoami response: %+v", whoami)
	}

	// Profile set + use + precedence test (profile works without explicit --url/--token).
	code, _, stderr = harness.run("", "auth", "profile", "set", "box", "--url", harness.workloadURL, "--token", accessToken, "--default")
	if code != exitCodeOK {
		t.Fatalf("profile set exit=%d stderr=%s", code, stderr)
	}
	code, profileWhoAmI, stderr := harness.run("", "auth", "whoami", "--json")
	if code != exitCodeOK {
		t.Fatalf("whoami via default profile exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(profileWhoAmI, `"agent-box"`) {
		t.Fatalf("expected profile whoami to return agent-box, got:\n%s", profileWhoAmI)
	}

	// Broker agent --once writes token sink atomically.
	agentDir := t.TempDir()
	sinkPath := filepath.Join(agentDir, "agent-token")
	agentConfigPath := filepath.Join(agentDir, "agent.yaml")
	agentYAML := "url: " + harness.workloadURL + "\n" +
		"client_id: " + minted.ClientID + "\n" +
		"client_secret: " + minted.ClientSecret + "\n" +
		"sink_path: " + sinkPath + "\n"
	if err := os.WriteFile(agentConfigPath, []byte(agentYAML), 0o600); err != nil {
		t.Fatalf("write agent.yaml: %v", err)
	}
	code, agentOut, stderr := harness.run("", "agent", "--config", agentConfigPath, "--once", "--json")
	if code != exitCodeOK {
		t.Fatalf("agent --once exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(agentOut, `"agent-box"`) {
		t.Fatalf("unexpected agent --once output: %s", agentOut)
	}
	sinkData, err := os.ReadFile(sinkPath)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(sinkData)), "bvd_tok_") {
		t.Fatalf("unexpected token sink content: %q err=%v", string(sinkData), err)
	}

	// Revoke token and verify it is rejected with exit code 3.
	code, _, stderr = harness.run("", "--url", harness.workloadURL, "--token", accessToken, "auth", "revoke", "--json")
	if code != exitCodeOK {
		t.Fatalf("auth revoke exit=%d stderr=%s", code, stderr)
	}
	code, _, _ = harness.run("", "--url", harness.workloadURL, "--token", accessToken, "auth", "whoami")
	if code != exitCodeAuth {
		t.Fatalf("expected exit code %d after revoke, got %d", exitCodeAuth, code)
	}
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
	if err := os.WriteFile(cfgPath, []byte(initialLocal), 0o600); err != nil {
		t.Fatalf("write initial cfg: %v", err)
	}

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
	if strings.Contains(exportMeta, "https://auth.dev.uzir.net") {
		t.Fatalf("export --out-file leaked secret value to stdout:\n%s", exportMeta)
	}

	mergedBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read merged ini: %v", err)
	}
	mergedText := string(mergedBytes)
	for _, want := range []string{
		"[uzir]",
		"dev/capture_fixture=true",
		"auth/base_url=https://auth.dev.uzir.net",
		"app/greeting=hello world",
		"[editor]",
		"theme=dark",
	} {
		if !strings.Contains(mergedText, want) {
			t.Fatalf("merged INI missing %q:\n%s", want, mergedText)
		}
	}
	if strings.Contains(mergedText, "stale.example.com") {
		t.Fatalf("stale key should have been overwritten:\n%s", mergedText)
	}

	// Export dotenv.
	dotenvOut := harness.mustAdmin("", "export", "--project", "uzir-agents", "--env", "dev", "--path", "/client", "--format", "dotenv")
	if !strings.Contains(dotenvOut, "AUTH__BASE_URL=https://auth.dev.uzir.net\n") ||
		!strings.Contains(dotenvOut, "APP__GREETING=\"hello world\"\n") {
		t.Fatalf("unexpected dotenv export:\n%s", dotenvOut)
	}

	// Export shell.
	shellOut := harness.mustAdmin("", "export", "--project", "uzir-agents", "--env", "dev", "--path", "/client", "--format", "shell")
	if !strings.Contains(shellOut, "export AUTH__BASE_URL='https://auth.dev.uzir.net'\n") {
		t.Fatalf("unexpected shell export:\n%s", shellOut)
	}

	// Export JSON.
	jsonOut := harness.mustAdmin("", "export", "--project", "uzir-agents", "--env", "dev", "--path", "/client", "--format", "json")
	var exportedMap map[string]string
	if err := json.Unmarshal([]byte(jsonOut), &exportedMap); err != nil {
		t.Fatalf("decode export json: %v", err)
	}
	if exportedMap["AUTH__BASE_URL"] != "https://auth.dev.uzir.net" {
		t.Fatalf("unexpected json export: %+v", exportedMap)
	}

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
		if runOut != "https://auth.dev.uzir.net|hello world" {
			t.Fatalf("unexpected boveda run output: %q", runOut)
		}

		exitCode, _, _ := harness.runAdmin(
			"",
			"run",
			"--project", "uzir-agents",
			"--env", "dev",
			"--path", "/client",
			"--",
			"sh", "-c", "exit 7",
		)
		if exitCode != 7 {
			t.Fatalf("expected child exit code 7, got %d", exitCode)
		}
	}
}

func TestAuditAdminBackupRestoreRekeyAndImport(t *testing.T) {
	harness := newTestHarness(t)

	harness.mustAdmin("", "project", "create", "ops", "--env", "prod", "--json")
	harness.mustAdmin("", "secret", "set", "--project", "ops", "--env", "prod", "--path", "/", "--value", "precious-secret", "API_KEY", "--json")

	// Audit list.
	auditOut := harness.mustAdmin("", "audit", "list", "--project", "ops", "--limit", "50", "--json")
	var auditResp client.ListAuditResponse
	if err := json.Unmarshal([]byte(auditOut), &auditResp); err != nil {
		t.Fatalf("decode audit json: %v", err)
	}
	if len(auditResp.Events) == 0 {
		t.Fatalf("expected at least one audit event for project ops")
	}

	// Admin status.
	statusOut := harness.mustAdmin("", "admin", "status", "--json")
	var status client.VaultStatusResponse
	if err := json.Unmarshal([]byte(statusOut), &status); err != nil {
		t.Fatalf("decode admin status: %v", err)
	}
	if status.ActiveKEKID != "kek-v1" || status.ProjectCount != 1 || status.SecretCount != 1 {
		t.Fatalf("unexpected admin status: %+v", status)
	}

	// Admin backup -> delete secret -> admin restore -> secret is back.
	backupPath := filepath.Join(t.TempDir(), "vault.backup.enc")
	harness.mustAdmin("", "admin", "backup", "--out-file", backupPath, "--json")

	harness.mustAdmin("", "secret", "delete", "--project", "ops", "--env", "prod", "--path", "/", "API_KEY", "--json")
	code, _, _ := harness.runAdmin("", "secret", "get", "--project", "ops", "--env", "prod", "--path", "/", "API_KEY")
	if code != exitCodeNotFound {
		t.Fatalf("expected exit code %d after delete, got %d", exitCodeNotFound, code)
	}

	harness.mustAdmin("", "admin", "restore", "--from-file", backupPath, "--json")
	restoredValue := harness.mustAdmin("", "secret", "get", "--project", "ops", "--env", "prod", "--path", "/", "--raw", "API_KEY")
	if restoredValue != "precious-secret" {
		t.Fatalf("expected restored secret %q, got %q", "precious-secret", restoredValue)
	}

	// Admin rekey --generate --kek-id kek-v2 --rewrap-all.
	rekeyOut := harness.mustAdmin("", "admin", "rekey", "--generate", "--kek-id", "kek-v2", "--rewrap-all", "--json")
	var rekeyResp adminRekeyResult
	if err := json.Unmarshal([]byte(rekeyOut), &rekeyResp); err != nil {
		t.Fatalf("decode rekey json: %v", err)
	}
	if rekeyResp.PreviousKEKID != "kek-v1" || rekeyResp.ActiveKEKID != "kek-v2" || len(rekeyResp.GeneratedKEK) != 64 {
		t.Fatalf("unexpected rekey response: %+v", rekeyResp)
	}

	// Verify secret still decrypts cleanly after rekey + rewrap-all.
	afterRekey := harness.mustAdmin("", "secret", "get", "--project", "ops", "--env", "prod", "--path", "/", "--raw", "API_KEY")
	if afterRekey != "precious-secret" {
		t.Fatalf("secret mismatch after rekey: got %q", afterRekey)
	}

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
	if err := json.Unmarshal([]byte(importOut), &report); err != nil {
		t.Fatalf("decode import report: %v", err)
	}
	if report.SecretsWritten != 1 || report.SecretsVerified != 1 {
		t.Fatalf("unexpected import report: %+v", report)
	}
	migratedVal := harness.mustAdmin("", "secret", "get", "--project", "migrated", "--env", "prod", "--path", "/deploy", "--raw", "TOKEN")
	if migratedVal != "migrated-val " {
		t.Fatalf("expected migrated exact value with trailing space, got %q", migratedVal)
	}
}

func TestExitCodes(t *testing.T) {
	harness := newTestHarness(t)

	// Exit code 0: success.
	code, _, _ := harness.run("", "version")
	if code != exitCodeOK {
		t.Fatalf("expected exit 0, got %d", code)
	}

	// Exit code 2: usage/flag error.
	code, _, _ = harness.run("", "secret", "get")
	if code != exitCodeUsage {
		t.Fatalf("expected exit 2 for missing args, got %d", code)
	}
	code, _, _ = harness.run("", "--log-level", "invalid", "version")
	if code != exitCodeUsage {
		t.Fatalf("expected exit 2 for invalid log level, got %d", code)
	}

	// Exit code 3: unauthorized / forbidden.
	code, _, _ = harness.run("", "--url", harness.adminURL, "--token", "bad-token", "admin", "status")
	if code != exitCodeAuth {
		t.Fatalf("expected exit 3 for bad token, got %d", code)
	}
	code, _, _ = harness.run("", "--url", harness.adminURL, "admin", "status")
	if code != exitCodeAuth {
		t.Fatalf("expected exit 3 for missing credentials, got %d", code)
	}

	// Exit code 4: not found (both missing resource and admin route on workload listener).
	code, _, _ = harness.runAdmin("", "project", "get", "does-not-exist")
	if code != exitCodeNotFound {
		t.Fatalf("expected exit 4 for missing project, got %d", code)
	}
	code, _, _ = harness.run("", "--url", harness.workloadURL, "--token", harness.bootstrapToken, "admin", "status")
	if code != exitCodeNotFound {
		t.Fatalf("expected exit 4 for admin route on workload listener, got %d", code)
	}
}

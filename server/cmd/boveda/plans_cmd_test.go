// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/model"
)

func TestCLIPlansEndToEndAllSupportedCommandsFileAndStdin(t *testing.T) {
	harness := newTestHarness(t)
	run := func(stdin string, args ...string) (int, string, string) {
		return harness.runAdmin(stdin, args...)
	}

	// Setup project and folder.
	code, _, stderr := run("", "project", "create", "demo", "--env", "prod,staging")
	require.Equal(t, exitCodeOK, code, stderr)
	code, _, stderr = run("", "folder", "create", "/db", "--project", "demo", "--env", "prod")
	require.Equal(t, exitCodeOK, code, stderr)

	// 1. secret set via --from-file: preview, mutate file -> conflict, restore file -> apply!
	tmpDir := t.TempDir()
	secretFile := filepath.Join(tmpDir, "db.secret")
	sentinelSecret := "CLI_PLAN_SENTINEL_SECRET_VALUE_4242"
	sentinelSHA := model.DigestBytes([]byte(sentinelSecret))
	require.NoError(t, os.WriteFile(secretFile, []byte(sentinelSecret), 0o600))

	code, stdout, stderr := run("", "--json", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--dry-run")
	require.Equal(t, exitCodeOK, code, stderr)
	assert.Empty(t, stderr)
	assert.NotContains(t, stdout, sentinelSecret)
	assert.NotContains(t, stdout, sentinelSHA)

	var putPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &putPreview))
	assert.Equal(t, client.PlanOperationSecretPut, putPreview.Operation)
	assert.Equal(t, "create", putPreview.Action)
	assert.NotEmpty(t, putPreview.PlanID)

	// Human preview output also stays redacted.
	code, humanOut, stderr := run("", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--dry-run")
	require.Equal(t, exitCodeOK, code, stderr)
	assert.Contains(t, humanOut, "Plan Preview")
	assert.Contains(t, humanOut, "Plan ID:")
	assert.NotContains(t, humanOut, sentinelSecret)
	assert.NotContains(t, humanOut, sentinelSHA)

	// Changing the file after preview MUST refuse commit with plan_conflict.
	require.NoError(t, os.WriteFile(secretFile, []byte("TAMPERED_SECRET_VALUE"), 0o600))
	code, _, stderr = run("", "--json", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--approve-plan", putPreview.PlanID)
	require.Equal(t, exitCodeFailure, code)
	assert.Contains(t, stderr, client.ErrorCodePlanConflict)

	// Restore original file and apply approved plan.
	require.NoError(t, os.WriteFile(secretFile, []byte(sentinelSecret), 0o600))
	code, stdout, stderr = run("", "--json", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--approve-plan", putPreview.PlanID)
	require.Equal(t, exitCodeOK, code, stderr)
	assert.NotContains(t, stdout, sentinelSecret)
	assert.NotContains(t, stdout, sentinelSHA)
	var putApplied client.PlanApplyResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &putApplied))
	assert.Equal(t, client.PlanApplyStatusApplied, putApplied.Status)
	require.NotNil(t, putApplied.Secret)
	assert.Equal(t, 1, putApplied.Secret.Version)
	assert.Empty(t, putApplied.Secret.SHA256)

	// Human-readable replay output must also omit secret value and SHA-256 digest.
	code, humanReplay, stderr := run("", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--approve-plan", putPreview.PlanID)
	require.Equal(t, exitCodeOK, code, stderr)
	assert.Contains(t, humanReplay, "[replayed]")
	assert.NotContains(t, humanReplay, sentinelSecret)
	assert.NotContains(t, humanReplay, sentinelSHA)

	// 2. secret set via --stdin resubmission (creates v2).
	stdinSecret := "CLI_STDIN_SECRET_V2"
	code, stdout, stderr = run(stdinSecret, "--json", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--stdin", "--dry-run")
	require.Equal(t, exitCodeOK, code, stderr)
	assert.NotContains(t, stdout, stdinSecret)
	var stdinPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &stdinPreview))

	// Changed stdin must fail.
	code, _, stderr = run("DIFFERENT_STDIN_SECRET", "--json", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--stdin", "--approve-plan", stdinPreview.PlanID)
	require.Equal(t, exitCodeFailure, code)
	assert.Contains(t, stderr, client.ErrorCodePlanConflict)

	// Exact stdin resubmission succeeds.
	code, stdout, stderr = run(stdinSecret, "--json", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--stdin", "--approve-plan", stdinPreview.PlanID)
	require.Equal(t, exitCodeOK, code, stderr)
	var stdinApplied client.PlanApplyResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &stdinApplied))
	require.NotNil(t, stdinApplied.Secret)
	assert.Equal(t, 2, stdinApplied.Secret.Version)

	// 3. secret rollback preview & apply.
	code, stdout, stderr = run("", "--json", "secret", "rollback", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--to", "1", "--dry-run")
	require.Equal(t, exitCodeOK, code, stderr)
	var rollbackPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &rollbackPreview))
	assert.Equal(t, client.PlanOperationSecretRollback, rollbackPreview.Operation)

	code, stdout, stderr = run("", "--json", "secret", "rollback", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--to", "1", "--approve-plan", rollbackPreview.PlanID)
	require.Equal(t, exitCodeOK, code, stderr)
	var rollbackApplied client.PlanApplyResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &rollbackApplied))
	require.NotNil(t, rollbackApplied.Secret)
	assert.Equal(t, 3, rollbackApplied.Secret.Version)

	// 4. secret delete preview & apply.
	code, stdout, stderr = run("", "--json", "secret", "delete", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--dry-run")
	require.Equal(t, exitCodeOK, code, stderr)
	var delSecPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &delSecPreview))
	assert.Equal(t, client.PlanRiskHigh, delSecPreview.Risk)

	code, _, stderr = run("", "--json", "secret", "delete", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--approve-plan", delSecPreview.PlanID)
	require.Equal(t, exitCodeOK, code, stderr)

	// 5. folder delete preview & apply.
	code, stdout, stderr = run("", "--json", "folder", "delete", "/db", "--project", "demo", "--env", "prod", "--dry-run")
	require.Equal(t, exitCodeOK, code, stderr)
	var delFolderPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &delFolderPreview))
	assert.Equal(t, client.PlanOperationFolderDelete, delFolderPreview.Operation)

	code, _, stderr = run("", "--json", "folder", "delete", "/db", "--project", "demo", "--env", "prod", "--approve-plan", delFolderPreview.PlanID)
	require.Equal(t, exitCodeOK, code, stderr)

	// 6. env delete preview & apply.
	code, stdout, stderr = run("", "--json", "env", "delete", "demo", "staging", "--dry-run")
	require.Equal(t, exitCodeOK, code, stderr)
	var delEnvPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &delEnvPreview))
	assert.Equal(t, client.PlanOperationEnvironmentDelete, delEnvPreview.Operation)

	code, _, stderr = run("", "--json", "env", "delete", "demo", "staging", "--approve-plan", delEnvPreview.PlanID)
	require.Equal(t, exitCodeOK, code, stderr)

	// 7. project delete preview & apply.
	code, stdout, stderr = run("", "--json", "project", "delete", "demo", "--dry-run")
	require.Equal(t, exitCodeOK, code, stderr)
	var delProjPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &delProjPreview))
	assert.Equal(t, client.PlanOperationProjectDelete, delProjPreview.Operation)

	code, _, stderr = run("", "--json", "project", "delete", "demo", "--approve-plan", delProjPreview.PlanID)
	require.Equal(t, exitCodeOK, code, stderr)

	// 8. identity apply via stdin (-f -) and file (-f), including disabled creation, trailing docs, unknown fields, and ambiguity.
	manifestYAML := `id: bot-disabled
name: bot-disabled
auth_type: universal
disabled: true
network_scope: private_only
policies:
  - effect: allow
    projects: ["demo"]
    environments: ["prod"]
    paths: ["/cfg"]
    actions: ["read"]
`
	code, stdout, stderr = run(manifestYAML, "--json", "identity", "apply", "-f", "-", "--dry-run")
	require.Equal(t, exitCodeOK, code, stderr)
	var idPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &idPreview))
	assert.Equal(t, client.PlanOperationIdentityApply, idPreview.Operation)
	assert.Equal(t, "create", idPreview.Action)

	// Apply via stdin resubmission creates disabled identity in one write.
	code, stdout, stderr = run(manifestYAML, "--json", "identity", "apply", "-f", "-", "--approve-plan", idPreview.PlanID)
	require.Equal(t, exitCodeOK, code, stderr)
	var idApplied client.PlanApplyResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &idApplied))
	require.NotNil(t, idApplied.Identity)
	assert.True(t, idApplied.Identity.Disabled)

	// Trailing YAML document rejected (exitCodeUsage).
	trailingYAML := manifestYAML + "---\nname: second-doc\n"
	code, _, stderr = run(trailingYAML, "identity", "apply", "-f", "-", "--dry-run")
	assert.Equal(t, exitCodeUsage, code)
	assert.Contains(t, stderr, "trailing")

	// Unknown field rejected (exitCodeUsage).
	unknownYAML := manifestYAML + "bogus_field: 123\n"
	code, _, stderr = run(unknownYAML, "identity", "apply", "-f", "-", "--dry-run")
	assert.Equal(t, exitCodeUsage, code)
	assert.Contains(t, stderr, "bogus_field")

	// Invalid flag combinations rejected with exitCodeUsage before hitting server.
	code, _, stderr = run("", "project", "delete", "demo", "--dry-run", "--approve-plan", "pln_123")
	assert.Equal(t, exitCodeUsage, code)
	assert.Contains(t, stderr, "cannot combine --dry-run with --approve-plan")

	code, _, stderr = run("", "project", "delete", "demo", "--approve-plan", "   ")
	assert.Equal(t, exitCodeUsage, code)
	assert.Contains(t, stderr, "non-empty plan ID")
}

func TestCLIOldServerAndDirectIdentityApplyDisabledSingleRequest(t *testing.T) {
	ctx := context.Background()

	var patchCalls atomic.Int32
	var postCalls atomic.Int32
	var advertisePlans atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		caps := []string{client.CapabilityAgentAccess}
		if advertisePlans.Load() {
			caps = append(caps, client.CapabilityPlans)
		}
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/healthz":
			_ = json.NewEncoder(writer).Encode(client.HealthResponse{
				Status:       "ok",
				Listener:     client.ListenerAdmin,
				Version:      "0.4.0",
				Capabilities: caps,
			})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/status":
			_ = json.NewEncoder(writer).Encode(client.VaultStatusResponse{
				Version:      "0.4.0",
				Capabilities: caps,
				ActiveKEKID:  "kek-1",
			})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/identities/disabled-direct":
			writer.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(writer).Encode(map[string]any{"error": "not found", "code": "not_found"})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities":
			postCalls.Add(1)
			var req client.CreateIdentityRequest
			_ = json.NewDecoder(request.Body).Decode(&req)
			writer.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(writer).Encode(client.Identity{
				ID:           req.ID,
				Name:         req.Name,
				AuthType:     req.AuthType,
				Disabled:     req.Disabled,
				NetworkScope: client.NetworkScopePrivateOnly,
			})
		case request.Method == http.MethodPatch && strings.HasPrefix(request.URL.Path, "/v1/admin/identities/"):
			patchCalls.Add(1)
			writer.WriteHeader(http.StatusOK)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer srv.Close()

	// Old server (no "plans" capability): --dry-run must fail closed cleanly.
	var stdout, stderr bytes.Buffer
	code := runCLI(ctx, []string{"--url", srv.URL, "--token", "tok", "project", "delete", "demo", "--dry-run"}, strings.NewReader(""), &stdout, &stderr)
	assert.Equal(t, exitCodeFailure, code)
	assert.Contains(t, stderr.String(), "plans")

	// Old server: direct identity apply with disabled=true must fail closed before POST!
	disabledManifest := "id: disabled-direct\nname: disabled-direct\nauth_type: universal\ndisabled: true\n"
	stdout.Reset()
	stderr.Reset()
	code = runCLI(ctx, []string{"--url", srv.URL, "--token", "tok", "identity", "apply", "-f", "-"}, strings.NewReader(disabledManifest), &stdout, &stderr)
	assert.Equal(t, exitCodeFailure, code)
	assert.Equal(t, int32(0), postCalls.Load(), "old server must not receive disabled create")
	assert.Equal(t, int32(0), patchCalls.Load())

	// Upgraded server (advertises "plans"): direct identity apply with disabled=true sends ONE POST and ZERO PATCHes.
	advertisePlans.Store(true)
	stdout.Reset()
	stderr.Reset()
	code = runCLI(ctx, []string{"--url", srv.URL, "--token", "tok", "--json", "identity", "apply", "-f", "-"}, strings.NewReader(disabledManifest), &stdout, &stderr)
	require.Equal(t, exitCodeOK, code, stderr.String())
	assert.Equal(t, int32(1), postCalls.Load())
	assert.Equal(t, int32(0), patchCalls.Load(), "disabled creation must never issue a second PATCH update")
}

func TestSecurityMetadataPlanDryRunOverridesAndConflicts(t *testing.T) {
	app := newCLIApp(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	root := app.newRootCommand()
	require.NoError(t, app.securityRegistry.ValidateCommandTree(root))

	planCommands := []struct {
		path          string
		requiresAdmin bool
		expectedRisk  SecurityRisk
		effects       []SecurityEffect
	}{
		{path: "identity apply", requiresAdmin: true, expectedRisk: SecurityRiskLow, effects: []SecurityEffect{EffectMetadataRead}},
		{path: "secret set", requiresAdmin: false, expectedRisk: SecurityRiskMedium, effects: []SecurityEffect{EffectCredentialAccess, EffectMetadataRead}},
		{path: "secret delete", requiresAdmin: false, expectedRisk: SecurityRiskLow, effects: []SecurityEffect{EffectMetadataRead}},
		{path: "secret rollback", requiresAdmin: false, expectedRisk: SecurityRiskLow, effects: []SecurityEffect{EffectMetadataRead}},
		{path: "project delete", requiresAdmin: true, expectedRisk: SecurityRiskLow, effects: []SecurityEffect{EffectMetadataRead}},
		{path: "env delete", requiresAdmin: true, expectedRisk: SecurityRiskLow, effects: []SecurityEffect{EffectMetadataRead}},
		{path: "folder delete", requiresAdmin: false, expectedRisk: SecurityRiskLow, effects: []SecurityEffect{EffectMetadataRead}},
	}

	for _, tc := range planCommands {
		t.Run(tc.path, func(t *testing.T) {
			freshApp := newCLIApp(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
			freshRoot := freshApp.newRootCommand()
			parts := strings.Fields(tc.path)
			targetCmd, _, findErr := freshRoot.Find(parts)
			require.NoError(t, findErr)
			require.NoError(t, targetCmd.Flags().Set("dry-run", "true"))

			resolved, err := freshApp.securityRegistry.Resolve(targetCmd)
			require.NoError(t, err)
			assert.False(t, resolved.MutatesState, "--dry-run must resolve to mutates_state=false")
			assert.False(t, resolved.EmitsCredentials)
			assert.Equal(t, tc.requiresAdmin, resolved.RequiresAdmin)
			assert.Equal(t, tc.expectedRisk, resolved.Risk)
			assert.Equal(t, tc.effects, resolved.Effects)

			conflictApp := newCLIApp(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
			conflictRoot := conflictApp.newRootCommand()
			conflictCmd, _, findErr := conflictRoot.Find(parts)
			require.NoError(t, findErr)
			require.NoError(t, conflictCmd.Flags().Set("dry-run", "true"))
			require.NoError(t, conflictCmd.Flags().Set("approve-plan", "pln_123"))

			_, err = conflictApp.securityRegistry.Resolve(conflictCmd)
			require.Error(t, err, "--dry-run + --approve-plan must fail closed as mode conflict")
		})
	}
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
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
)

func TestCLIAgentPresetManifestWhoAmIAndPolicySimulation(t *testing.T) {
	harness := newTestHarness(t)

	// 1. identity create --agent applies defaults: metadata, private_only, 900s token TTL, 3600s max TTL.
	createOut := harness.mustAdmin("",
		"identity", "create", "agent-default",
		"--agent",
		"--allow", "app:prod:/cfg/**=list,read",
		"--json",
	)
	var created client.Identity
	require.NoError(t, json.Unmarshal([]byte(createOut), &created))
	assert.Equal(t, client.AgentAccessMetadata, created.AgentAccess)
	assert.Equal(t, client.NetworkScopePrivateOnly, created.NetworkScope)
	assert.Equal(t, 900, created.TokenTTLSeconds)
	assert.Equal(t, 3600, created.MaxTTLSeconds)

	// Explicit --max-ttl below 15m automatically caps default --token-ttl to match max-ttl.
	shortMaxOut := harness.mustAdmin("",
		"identity", "create", "agent-short-ttl",
		"--agent",
		"--max-ttl", "5m",
		"--allow", "app:prod:/cfg/**=list",
		"--json",
	)
	var shortMax client.Identity
	require.NoError(t, json.Unmarshal([]byte(shortMaxOut), &shortMax))
	assert.Equal(t, 300, shortMax.TokenTTLSeconds)
	assert.Equal(t, 300, shortMax.MaxTTLSeconds)

	// Explicit TTL overflow on --agent is rejected.
	code, _, stderr := harness.runAdmin("",
		"identity", "create", "agent-bad-ttl",
		"--agent",
		"--max-ttl", "2h",
		"--allow", "app:prod:/cfg/**=list",
	)
	assert.NotEqual(t, exitCodeOK, code)
	assert.Contains(t, stderr, "3600")

	// 2. identity list and identity get display agent_access in human output.
	listText := harness.mustAdmin("", "identity", "list")
	assert.Contains(t, listText, "AGENT")
	assert.Contains(t, listText, "metadata")

	getText := harness.mustAdmin("", "identity", "get", created.ID)
	assert.Contains(t, getText, "Agent Access:  metadata")

	// 3. identity create-github-oidc --agent defaults to metadata + private_only + 900s/3600s,
	//    and explicitly configured public read OIDC works for hosted runners.
	oidcPrivateOut := harness.mustAdmin("",
		"identity", "create-github-oidc", "gha-agent-private",
		"--agent",
		"--repo", "cafecito-games/boveda",
		"--allow", "app:prod:/ci/**=list",
		"--json",
	)
	var oidcPrivate githubOIDCCreateResult
	require.NoError(t, json.Unmarshal([]byte(oidcPrivateOut), &oidcPrivate))
	assert.Equal(t, client.AgentAccessMetadata, oidcPrivate.Identity.AgentAccess)
	assert.Equal(t, client.NetworkScopePrivateOnly, oidcPrivate.Identity.NetworkScope)
	assert.Equal(t, 900, oidcPrivate.Identity.TokenTTLSeconds)
	assert.Equal(t, 3600, oidcPrivate.Identity.MaxTTLSeconds)

	oidcPublicOut := harness.mustAdmin("",
		"identity", "create-github-oidc", "gha-agent-public-read",
		"--agent-access", "read",
		"--network", "any",
		"--repo", "cafecito-games/boveda",
		"--allow", "app:prod:/ci/**=list,read",
		"--json",
	)
	var oidcPublic githubOIDCCreateResult
	require.NoError(t, json.Unmarshal([]byte(oidcPublicOut), &oidcPublic))
	assert.Equal(t, client.AgentAccessRead, oidcPublic.Identity.AgentAccess)
	assert.Equal(t, client.NetworkScopeAny, oidcPublic.Identity.NetworkScope)

	// 4. identity provision --agent creates restricted identity + client secret, and auth whoami shows agent_access.
	provOut := harness.mustAdmin("",
		"identity", "provision", "agent-device",
		"--agent",
		"--agent-access", "read_write",
		"--allow", "app:prod:/cfg/**=list,read,write",
		"--stdout",
		"--json",
	)
	var provPayload enrollmentPayload
	require.NoError(t, json.Unmarshal([]byte(provOut), &provPayload))

	// Login as provisioned agent and run auth whoami in both JSON and text modes.
	code, loginRaw, stderr := harness.run("",
		"--url", harness.adminURL,
		"auth", "login", "--universal",
		"--client-id", provPayload.ClientID,
		"--client-secret", provPayload.ClientSecret,
		"--raw",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	agentToken := strings.TrimSpace(loginRaw)

	code, whoJSON, stderr := harness.run("",
		"--url", harness.adminURL,
		"--token", agentToken,
		"auth", "whoami", "--json",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	var whoami client.WhoAmIResponse
	require.NoError(t, json.Unmarshal([]byte(whoJSON), &whoami))
	assert.Equal(t, client.AgentAccessReadWrite, whoami.AgentAccess)

	code, whoText, stderr := harness.run("",
		"--url", harness.adminURL,
		"--token", agentToken,
		"auth", "whoami",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Contains(t, whoText, "Agent Access:  read_write")

	// 5. identity policy check requires --operation for ambiguous write on restricted identity,
	//    and distinguishes secret.put (ALLOW) from secret.rollback (DENY).
	code, _, stderr = harness.runAdmin("",
		"identity", "policy", "check", provPayload.IdentityID,
		"--action", "write",
		"--project", "app", "--env", "prod", "--path", "/cfg/KEY",
		"--listener", "admin",
	)
	assert.NotEqual(t, exitCodeOK, code)
	assert.Contains(t, stderr, "ambiguous")

	putCheckOut := harness.mustAdmin("",
		"identity", "policy", "check", provPayload.IdentityID,
		"--operation", "secret.put",
		"--project", "app", "--env", "prod", "--path", "/cfg/KEY",
		"--listener", "admin",
		"--json",
	)
	var putCheck client.PolicyCheckResponse
	require.NoError(t, json.Unmarshal([]byte(putCheckOut), &putCheck))
	assert.True(t, putCheck.Allowed)
	assert.Equal(t, client.OperationSecretPut, putCheck.Operation)
	assert.Equal(t, client.AgentAccessReadWrite, putCheck.AgentAccess)

	rollbackCheckOut := harness.mustAdmin("",
		"identity", "policy", "check", provPayload.IdentityID,
		"--operation", "secret.rollback",
		"--project", "app", "--env", "prod", "--path", "/cfg/KEY",
		"--listener", "admin",
		"--json",
	)
	var rollbackCheck client.PolicyCheckResponse
	require.NoError(t, json.Unmarshal([]byte(rollbackCheckOut), &rollbackCheck))
	assert.False(t, rollbackCheck.Allowed)
	assert.Equal(t, client.OperationSecretRollback, rollbackCheck.Operation)

	// 6. identity update --agent-access narrows in place and rejects broadening.
	narrowedOut := harness.mustAdmin("",
		"identity", "update", provPayload.IdentityID,
		"--agent-access", "metadata",
		"--json",
	)
	var narrowed client.Identity
	require.NoError(t, json.Unmarshal([]byte(narrowedOut), &narrowed))
	assert.Equal(t, client.AgentAccessMetadata, narrowed.AgentAccess)

	code, _, stderr = harness.runAdmin("",
		"identity", "update", provPayload.IdentityID,
		"--agent-access", "read",
	)
	assert.NotEqual(t, exitCodeOK, code)
	assert.Contains(t, stderr, "broaden")

	// 7. identity apply -f manifest supports agent_access create and idempotent repeat.
	manifestPath := filepath.Join(t.TempDir(), "agent-manifest.yaml")
	manifestYAML := `id: agent-manifest
name: agent-manifest
auth_type: universal
agent_access: read
network_scope: private_only
token_ttl_seconds: 600
max_ttl_seconds: 1800
policies:
  - effect: allow
    projects: [app]
    environments: [prod]
    paths: ["/cfg/**"]
    actions: [list, read]
`
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifestYAML), 0o600))

	applyCreate := harness.mustAdmin("", "identity", "apply", "-f", manifestPath, "--json")
	var appliedCreate applyIdentityResult
	require.NoError(t, json.Unmarshal([]byte(applyCreate), &appliedCreate))
	assert.Equal(t, "created", appliedCreate.Action)
	assert.Equal(t, client.AgentAccessRead, appliedCreate.Identity.AgentAccess)

	applyUpdate := harness.mustAdmin("", "identity", "apply", "-f", manifestPath, "--json")
	var appliedUpdate applyIdentityResult
	require.NoError(t, json.Unmarshal([]byte(applyUpdate), &appliedUpdate))
	assert.Equal(t, "updated", appliedUpdate.Action)
	assert.Equal(t, client.AgentAccessRead, appliedUpdate.Identity.AgentAccess)
}

func TestCLIOldServerRefusesRestrictedAgentCreation(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	isolateVaultEnv(t)

	var createHits atomic.Int32
	oldServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/status":
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{"version":"0.4.0","storage_driver":"memory","active_kek_id":"kek-v1"}`))
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities":
			createHits.Add(1)
			writer.WriteHeader(http.StatusCreated)
			_, _ = writer.Write([]byte(`{"id":"should-not-exist","name":"should-not-exist"}`))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer oldServer.Close()

	var stdout, stderr bytes.Buffer
	code := runCLI(t.Context(), []string{
		"--url", oldServer.URL,
		"--token", "bootstrap-tok",
		"identity", "create", "agent-old-server",
		"--agent",
		"--allow", "app:prod:/cfg/**=list",
	}, strings.NewReader(""), &stdout, &stderr)
	assert.NotEqual(t, exitCodeOK, code)
	assert.Contains(t, stderr.String(), "agent_access")
	assert.Equal(t, int32(0), createHits.Load(), "CLI must never send restricted create to an old server without agent_access capability")
}

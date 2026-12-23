// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/server"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

func setupPlanHTTPTestServers(t *testing.T) (*httptest.Server, *httptest.Server, *vault.Vault, *bytes.Buffer, string) {
	t.Helper()

	var cfg config.Config
	cfg.ApplyDefaults()
	cfg.Storage.Driver = "memory"
	cfg.Storage.KEK = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg.Storage.KEKID = "kek-http-plan"
	cfg.Auth.BootstrapAdminToken = "bvd_admin_http_plan_token"
	cfg.Server.AllowAdminOnWorkload = false

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	v, err := vault.Open(context.Background(), vault.Options{
		Config:  cfg,
		Store:   storage.NewMemoryStore("http-plan-test"),
		Version: "1.0.0-test",
		Logger:  logger,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Close(context.Background()) })

	srv, err := server.New(v, cfg, logger)
	require.NoError(t, err)

	workloadTS := httptest.NewServer(srv.WorkloadHandler())
	adminTS := httptest.NewServer(srv.AdminHandler())
	t.Cleanup(workloadTS.Close)
	t.Cleanup(adminTS.Close)

	return workloadTS, adminTS, v, &logBuf, cfg.Auth.BootstrapAdminToken
}

func TestHTTPPlansSplitListenerAuthorizationAndStrictJSON(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	workloadTS, adminTS, _, logBuf, adminToken := setupPlanHTTPTestServers(t)

	adminClient, err := client.New(adminTS.URL, client.WithHTTPClient(adminTS.Client()), client.WithToken(adminToken))
	require.NoError(t, err)
	adminOnWorkload, err := client.New(workloadTS.URL, client.WithHTTPClient(workloadTS.Client()), client.WithToken(adminToken))
	require.NoError(t, err)

	// Health on BOTH listeners advertises "plans".
	wHealth, err := adminOnWorkload.Health(ctx)
	require.NoError(t, err)
	assert.True(t, wHealth.HasCapability(client.CapabilityPlans))
	aHealth, err := adminClient.Health(ctx)
	require.NoError(t, err)
	assert.True(t, aHealth.HasCapability(client.CapabilityPlans))

	// Bootstrap project + workload writer identity + restricted agent writer identity.
	_, err = adminClient.CreateProject(ctx, client.CreateProjectRequest{Slug: "app", Environments: []string{"prod"}})
	require.NoError(t, err)

	writerID, err := adminClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		ID:           "svc-writer",
		Name:         "svc-writer",
		AuthType:     client.AuthTypeUniversal,
		NetworkScope: client.NetworkScopeAny,
		Policies: []client.PolicyRule{
			{Effect: client.PolicyEffectAllow, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/svc/**"}, Actions: []string{client.ActionWrite}},
		},
	})
	require.NoError(t, err)
	writerSec, err := adminClient.CreateClientSecret(ctx, writerID.ID, client.CreateClientSecretRequest{})
	require.NoError(t, err)

	writerWorkloadClient, err := client.New(workloadTS.URL, client.WithHTTPClient(workloadTS.Client()))
	require.NoError(t, err)
	tokResp, err := writerWorkloadClient.LoginUniversal(ctx, writerSec.ClientID, writerSec.ClientSecret)
	require.NoError(t, err)
	writerWorkloadClient.SetToken(tokResp.AccessToken)

	writerAdminClient, err := client.New(adminTS.URL, client.WithHTTPClient(adminTS.Client()), client.WithToken(tokResp.AccessToken))
	require.NoError(t, err)

	// 1. Unauthenticated POST /v1/plans -> 401.
	unauthReq, err := http.NewRequestWithContext(ctx, http.MethodPost, workloadTS.URL+"/v1/plans", bytes.NewBufferString(`{"operation":"project.delete","project_delete":{"project":"app"}}`))
	require.NoError(t, err)
	unauthReq.Header.Set("Content-Type", "application/json")
	unauthResp, err := workloadTS.Client().Do(unauthReq)
	require.NoError(t, err)
	_ = unauthResp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, unauthResp.StatusCode)

	// 2. Admin operation on Workload Listener (allow_admin_on_workload=false) -> 403 Forbidden.
	_, err = adminOnWorkload.CreatePlan(ctx, client.PlanRequest{
		Operation:     client.PlanOperationProjectDelete,
		ProjectDelete: &client.PlanProjectDeleteInput{Project: "app"},
	})
	require.Error(t, err)
	assert.True(t, client.IsForbidden(err))

	// 3. Non-admin writer can preview & apply secret.put on Workload Listener.
	sentinel := "HTTP_PLAN_SUPER_SECRET_SENTINEL_777"
	putPlanReq := client.PlanRequest{
		Operation: client.PlanOperationSecretPut,
		SecretPut: &client.PlanSecretPutInput{
			Project:       "app",
			Environment:   "prod",
			Path:          "/svc",
			Name:          "TOKEN",
			Value:         sentinel,
			Encoding:      client.EncodingUTF8,
			CreateFolders: true,
		},
	}
	preview, err := writerWorkloadClient.CreatePlan(ctx, putPlanReq)
	require.NoError(t, err)
	assert.NotEmpty(t, preview.PlanID)

	// Cross-listener apply (previewed on workload, attempted on admin listener) -> 409 plan_conflict.
	_, err = writerAdminClient.ApplyPlan(ctx, preview.PlanID, putPlanReq)
	require.Error(t, err)
	assert.True(t, client.IsPlanConflict(err))

	// Apply on same workload listener succeeds.
	applied, err := writerWorkloadClient.ApplyPlan(ctx, preview.PlanID, putPlanReq)
	require.NoError(t, err)
	assert.Equal(t, client.PlanApplyStatusApplied, applied.Status)
	require.NotNil(t, applied.Secret)
	assert.Equal(t, 1, applied.Secret.Version)

	// Non-admin writer attempting secret.delete (no delete permission) -> 403 Forbidden.
	_, err = writerWorkloadClient.CreatePlan(ctx, client.PlanRequest{
		Operation: client.PlanOperationSecretDelete,
		SecretDelete: &client.PlanSecretDeleteInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/svc",
			Name:        "NONEXISTENT",
		},
	})
	require.Error(t, err)
	assert.True(t, client.IsForbidden(err), "must deny without leaking whether secret exists")

	// 4. Restricted agent_access=write identity can preview secret.put in existing folder,
	//    but is denied secret.delete, secret.rollback, folder.delete, and missing-folder create_folders=true.
	agentID, err := adminClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		ID:           "agent-writer",
		Name:         "agent-writer",
		AuthType:     client.AuthTypeUniversal,
		AgentAccess:  client.AgentAccessWrite,
		NetworkScope: client.NetworkScopePrivateOnly,
		Policies: []client.PolicyRule{
			{Effect: client.PolicyEffectAllow, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/svc/**"}, Actions: []string{client.ActionWrite, client.ActionDelete}},
		},
	})
	require.NoError(t, err)
	agentSec, err := adminClient.CreateClientSecret(ctx, agentID.ID, client.CreateClientSecretRequest{})
	require.NoError(t, err)

	agentClient, err := client.New(adminTS.URL, client.WithHTTPClient(adminTS.Client()))
	require.NoError(t, err)
	agentTok, err := agentClient.LoginUniversal(ctx, agentSec.ClientID, agentSec.ClientSecret)
	require.NoError(t, err)
	agentClient.SetToken(agentTok.AccessToken)

	// Allowed: secret.put in existing /svc folder.
	agentPreview, err := agentClient.CreatePlan(ctx, client.PlanRequest{
		Operation: client.PlanOperationSecretPut,
		SecretPut: &client.PlanSecretPutInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/svc",
			Name:        "TOKEN",
			Value:       "agent-updated",
		},
	})
	require.NoError(t, err)
	assert.NotEmpty(t, agentPreview.PlanID)

	// Denied: secret.put with create_folders=true into missing folder (folder.create denied by agent_access=write).
	_, err = agentClient.CreatePlan(ctx, client.PlanRequest{
		Operation: client.PlanOperationSecretPut,
		SecretPut: &client.PlanSecretPutInput{
			Project:       "app",
			Environment:   "prod",
			Path:          "/svc/newfolder",
			Name:          "TOKEN",
			Value:         "val",
			CreateFolders: true,
		},
	})
	require.Error(t, err)
	assert.True(t, client.IsForbidden(err))

	// Denied: secret.delete and secret.rollback.
	_, err = agentClient.CreatePlan(ctx, client.PlanRequest{
		Operation:    client.PlanOperationSecretDelete,
		SecretDelete: &client.PlanSecretDeleteInput{Project: "app", Environment: "prod", Path: "/svc", Name: "TOKEN"},
	})
	require.Error(t, err)
	assert.True(t, client.IsForbidden(err))

	_, err = agentClient.CreatePlan(ctx, client.PlanRequest{
		Operation:      client.PlanOperationSecretRollback,
		SecretRollback: &client.PlanSecretRollbackInput{Project: "app", Environment: "prod", Path: "/svc", Name: "TOKEN", TargetVersion: 1},
	})
	require.Error(t, err)
	assert.True(t, client.IsForbidden(err))

	// 5. Strict JSON decoding rejects unknown fields, trailing documents, and multi-payload requests.
	badPayloads := []string{
		`{"operation":"project.delete","project_delete":{"project":"app"},"unknown_field":true}`,
		`{"operation":"project.delete","project_delete":{"project":"app","extra":1}}`,
		`{"operation":"project.delete","project_delete":{"project":"app"}}{"trailing":1}`,
		`{"operation":"project.delete","project_delete":{"project":"app"},"environment_delete":{"project":"app","environment":"prod"}}`,
	}
	for _, rawBody := range badPayloads {
		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, adminTS.URL+"/v1/plans", bytes.NewBufferString(rawBody))
		require.NoError(t, reqErr)
		httpReq.Header.Set("Authorization", "Bearer "+adminToken)
		httpReq.Header.Set("Content-Type", "application/json")
		resp, doErr := adminTS.Client().Do(httpReq)
		require.NoError(t, doErr)
		var errBody map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "payload should be rejected with 400: %s", rawBody)
		assert.Equal(t, "invalid_input", errBody["code"], "payload=%s", rawBody)
	}

	// 6. Server logs must never contain the sentinel secret or its SHA-256 digest.
	logText := logBuf.String()
	assert.NotContains(t, logText, sentinel)
	assert.NotContains(t, logText, model.DigestBytes([]byte(sentinel)))
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func TestPlanWireEnums(t *testing.T) {
	validOps := []string{
		client.PlanOperationIdentityApply,
		client.PlanOperationSecretPut,
		client.PlanOperationSecretDelete,
		client.PlanOperationSecretRollback,
		client.PlanOperationProjectDelete,
		client.PlanOperationEnvironmentDelete,
		client.PlanOperationFolderDelete,
	}
	for _, op := range validOps {
		assert.True(t, client.ValidPlanOperation(op), "expected valid plan operation %q", op)
	}
	for _, invalid := range []string{"", "secret.set", "env.delete", "rekey", "backup", "*"} {
		assert.False(t, client.ValidPlanOperation(invalid), "expected invalid plan operation %q", invalid)
	}

	for _, risk := range []string{client.PlanRiskLow, client.PlanRiskMedium, client.PlanRiskHigh} {
		assert.True(t, client.ValidPlanRisk(risk), "expected valid risk %q", risk)
	}
	for _, invalid := range []string{"", "critical", "LOW", "none"} {
		assert.False(t, client.ValidPlanRisk(invalid), "expected invalid risk %q", invalid)
	}

	for _, escalation := range []string{
		client.PrivilegeEscalationTrue,
		client.PrivilegeEscalationFalse,
		client.PrivilegeEscalationUnknown,
	} {
		assert.True(t, client.ValidPrivilegeEscalation(escalation), "expected valid privilege_escalation %q", escalation)
	}
	for _, invalid := range []string{"", "yes", "no", "TRUE", "maybe"} {
		assert.False(t, client.ValidPrivilegeEscalation(invalid), "expected invalid privilege_escalation %q", invalid)
	}
}

func TestRequireHealthCapabilityAndOldServerFailClosed(t *testing.T) {
	var planCreateCalls atomic.Int32
	var planApplyCalls atomic.Int32
	var identityCreateCalls atomic.Int32
	var healthCalls atomic.Int32
	var statusCalls atomic.Int32

	oldServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/healthz":
			healthCalls.Add(1)
			writeJSON(t, writer, http.StatusOK, map[string]any{
				"status":       "ok",
				"listener":     client.ListenerWorkload,
				"version":      "0.4.0",
				"capabilities": []string{client.CapabilityAgentAccess},
			})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/status":
			statusCalls.Add(1)
			writeJSON(t, writer, http.StatusOK, map[string]any{
				"version":        "0.4.0",
				"capabilities":   []string{client.CapabilityAgentAccess},
				"storage_driver": "memory",
				"active_kek_id":  "kek-v1",
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/plans":
			planCreateCalls.Add(1)
			writeJSON(t, writer, http.StatusOK, client.PlanResponse{})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/plans/pln_123/apply":
			planApplyCalls.Add(1)
			writeJSON(t, writer, http.StatusOK, client.PlanApplyResponse{})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities":
			identityCreateCalls.Add(1)
			writeJSON(t, writer, http.StatusCreated, client.Identity{ID: "disabled-1", Name: "disabled-1", Disabled: false})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer oldServer.Close()

	apiClient, err := client.New(oldServer.URL,
		client.WithHTTPClient(oldServer.Client()),
		client.WithToken("tok"),
	)
	require.NoError(t, err)
	ctx := context.Background()

	require.NoError(t, apiClient.RequireHealthCapability(ctx, client.CapabilityAgentAccess))

	err = apiClient.RequireHealthCapability(ctx, client.CapabilityPlans)
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))
	var capErr *client.UnsupportedCapabilityError
	require.ErrorAs(t, err, &capErr)
	assert.Equal(t, client.CapabilityPlans, capErr.Capability)
	assert.Equal(t, "0.4.0", capErr.ServerVersion)

	err = apiClient.RequireHealthCapability(ctx, "   ")
	require.Error(t, err)

	// CreatePlan must fail closed before POST /v1/plans on an older server.
	_, err = apiClient.CreatePlan(ctx, client.PlanRequest{
		Operation: client.PlanOperationSecretPut,
		SecretPut: &client.PlanSecretPutInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/db",
			Name:        "PASSWORD",
			Value:       "super-secret-never-sent",
		},
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))
	assert.Equal(t, int32(0), planCreateCalls.Load(), "old server must not receive POST /v1/plans")

	// ApplyPlan must fail closed before POST /v1/plans/{id}/apply on an older server.
	_, err = apiClient.ApplyPlan(ctx, "pln_123", client.PlanRequest{
		Operation: client.PlanOperationSecretDelete,
		SecretDelete: &client.PlanSecretDeleteInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/db",
			Name:        "PASSWORD",
		},
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))
	assert.Equal(t, int32(0), planApplyCalls.Load(), "old server must not receive POST /v1/plans/{id}/apply")

	// Empty plan ID fails locally before any HTTP call.
	healthBeforeEmpty := healthCalls.Load()
	_, err = apiClient.ApplyPlan(ctx, "   ", client.PlanRequest{Operation: client.PlanOperationProjectDelete})
	require.Error(t, err)
	assert.Equal(t, healthBeforeEmpty, healthCalls.Load())

	// CreateIdentity with Disabled=true must fail closed before POST against an older server.
	_, err = apiClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		Name:     "disabled-1",
		AuthType: client.AuthTypeUniversal,
		Disabled: true,
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))
	assert.Equal(t, int32(0), identityCreateCalls.Load(), "old server must not receive disabled=true create")
	assert.Equal(t, int32(1), statusCalls.Load())
}

func TestCreateIdentityDisabledRoundTripAndSilentDropProtection(t *testing.T) {
	var dropDisabled atomic.Bool
	var received map[string]any

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/admin/status":
			writeJSON(t, writer, http.StatusOK, client.VaultStatusResponse{
				Version:      "0.5.0",
				Capabilities: []string{client.CapabilityAgentAccess, client.CapabilityPlans},
				ActiveKEKID:  "kek-v1",
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/admin/identities":
			decodeJSON(t, request.Body, &received)
			disabled, _ := received["disabled"].(bool)
			if dropDisabled.Load() {
				disabled = false
			}
			writeJSON(t, writer, http.StatusCreated, client.Identity{
				ID:          "svc-disabled",
				Name:        "svc-disabled",
				AuthType:    client.AuthTypeUniversal,
				AgentAccess: client.AgentAccessMetadata,
				Disabled:    disabled,
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithToken("admin-tok"),
	)
	require.NoError(t, err)
	ctx := context.Background()

	created, err := apiClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		Name:        "svc-disabled",
		AuthType:    client.AuthTypeUniversal,
		AgentAccess: client.AgentAccessMetadata,
		Disabled:    true,
	})
	require.NoError(t, err)
	assert.True(t, created.Disabled)
	assert.Equal(t, true, received["disabled"])

	dropDisabled.Store(true)
	_, err = apiClient.CreateIdentity(ctx, client.CreateIdentityRequest{
		Name:     "svc-disabled",
		AuthType: client.AuthTypeUniversal,
		Disabled: true,
	})
	require.Error(t, err)
	assert.True(t, client.IsUnsupportedCapability(err))

	// Ordinary CreateIdentity without Disabled omits disabled from JSON.
	rawOrdinary, err := json.Marshal(client.CreateIdentityRequest{
		Name:     "active-id",
		AuthType: client.AuthTypeUniversal,
	})
	require.NoError(t, err)
	assert.NotContains(t, string(rawOrdinary), `"disabled"`)
}

func TestPlansRoundTripCacheInvalidationAndErrorCodes(t *testing.T) {
	var listCalls atomic.Int32
	var applyAttempts atomic.Int32
	var lastPlanReq client.PlanRequest
	var lastApplyPath string
	var lastApplyReq client.PlanRequest

	expiresAt := time.Date(2026, 12, 23, 18, 25, 0, 0, time.UTC)
	createdAt := time.Date(2026, 12, 23, 18, 20, 0, 0, time.UTC)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/healthz":
			writeJSON(t, writer, http.StatusOK, client.HealthResponse{
				Status:       "ok",
				Listener:     client.ListenerWorkload,
				Version:      "0.5.0",
				Capabilities: []string{client.CapabilityAgentAccess, client.CapabilityPlans},
			})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/projects/app/envs/prod/secrets":
			listCalls.Add(1)
			writeJSON(t, writer, http.StatusOK, client.ListSecretsResponse{
				Project:     "app",
				Environment: "prod",
				Path:        "/db",
				Secrets: []client.SecretItem{
					{
						SecretMetadata: client.SecretMetadata{
							Project:     "app",
							Environment: "prod",
							Path:        "/db",
							Name:        "PASSWORD",
							Version:     1,
							ByteLength:  6,
						},
						Value:    "secret",
						Encoding: client.EncodingUTF8,
						HasValue: true,
					},
				},
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/plans":
			decodeJSON(t, request.Body, &lastPlanReq)
			writeJSON(t, writer, http.StatusOK, client.PlanResponse{
				PlanID:    "pln_abc123",
				Operation: lastPlanReq.Operation,
				Action:    "update",
				Target: client.PlanTarget{
					Project:     "app",
					Environment: "prod",
					Path:        "/db",
					Name:        "PASSWORD",
					Resource:    "app/prod/db/PASSWORD",
				},
				NoOp: false,
				Changes: []client.PlanChange{
					{
						Field:    "value",
						Action:   "update",
						Redacted: true,
						Detail:   "redacted",
					},
				},
				AffectedCounts:      client.PlanAffectedCounts{Secrets: 1},
				Risk:                client.PlanRiskMedium,
				Effects:             []string{"credential_access", "remote_write"},
				PrivilegeEscalation: client.PrivilegeEscalationFalse,
				RequiresApproval:    true,
				CreatedAt:           createdAt,
				ExpiresAt:           &expiresAt,
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/plans/pln_abc123/apply":
			lastApplyPath = request.URL.Path
			decodeJSON(t, request.Body, &lastApplyReq)
			writeJSON(t, writer, http.StatusOK, client.PlanApplyResponse{
				PlanID:    "pln_abc123",
				Operation: lastApplyReq.Operation,
				Action:    "updated",
				Status:    client.PlanApplyStatusApplied,
				Replayed:  false,
				Target: client.PlanTarget{
					Project:     "app",
					Environment: "prod",
					Path:        "/db",
					Name:        "PASSWORD",
					Resource:    "app/prod/db/PASSWORD",
				},
				AppliedAt: createdAt.Add(time.Second),
				Secret: &client.SecretMetadata{
					Project:     "app",
					Environment: "prod",
					Path:        "/db",
					Name:        "PASSWORD",
					Version:     2,
					ByteLength:  8,
				},
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/plans/pln_conflict/apply":
			writeJSON(t, writer, http.StatusConflict, map[string]any{
				"error": "plan is expired or does not match current state",
				"code":  client.ErrorCodePlanConflict,
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/plans/pln_indeterminate/apply":
			applyAttempts.Add(1)
			// Return 503 with plan_indeterminate to verify the SDK never blindly retries indeterminate commits.
			writeJSON(t, writer, http.StatusServiceUnavailable, map[string]any{
				"error": "plan commit outcome is indeterminate; reconcile current state before replanning",
				"code":  client.ErrorCodePlanIndeterminate,
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithToken("workload-tok"),
		client.WithFolderCache(true),
		client.WithMaxAttempts(3),
		client.WithRetryBaseDelay(time.Millisecond),
	)
	require.NoError(t, err)
	ctx := context.Background()

	// Prime folder cache.
	_, err = apiClient.ListSecrets(ctx, "app", "prod", "/db", false, true)
	require.NoError(t, err)
	assert.Equal(t, int32(1), listCalls.Load())
	// Cached hit.
	_, err = apiClient.ListSecrets(ctx, "app", "prod", "/db", false, true)
	require.NoError(t, err)
	assert.Equal(t, int32(1), listCalls.Load())

	req := client.PlanRequest{
		Operation: client.PlanOperationSecretPut,
		SecretPut: &client.PlanSecretPutInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/db",
			Name:        "PASSWORD",
			Value:       "newvalue",
			Encoding:    client.EncodingUTF8,
		},
	}

	preview, err := apiClient.CreatePlan(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, "pln_abc123", preview.PlanID)
	assert.Equal(t, client.PlanOperationSecretPut, preview.Operation)
	assert.Equal(t, client.PlanRiskMedium, preview.Risk)
	assert.Equal(t, client.PrivilegeEscalationFalse, preview.PrivilegeEscalation)
	assert.True(t, preview.RequiresApproval)
	require.NotNil(t, preview.ExpiresAt)
	assert.Equal(t, expiresAt, *preview.ExpiresAt)

	applied, err := apiClient.ApplyPlan(ctx, preview.PlanID, req)
	require.NoError(t, err)
	assert.Equal(t, "/v1/plans/pln_abc123/apply", lastApplyPath)
	assert.Equal(t, client.PlanApplyStatusApplied, applied.Status)
	require.NotNil(t, applied.Secret)
	assert.Equal(t, 2, applied.Secret.Version)

	// Folder cache must have been invalidated by ApplyPlan.
	_, err = apiClient.ListSecrets(ctx, "app", "prod", "/db", false, true)
	require.NoError(t, err)
	assert.Equal(t, int32(2), listCalls.Load())

	// Plan conflict error helper check.
	_, err = apiClient.ApplyPlan(ctx, "pln_conflict", req)
	require.Error(t, err)
	assert.True(t, client.IsConflict(err))
	assert.True(t, client.IsPlanConflict(err))
	assert.False(t, client.IsPlanIndeterminate(err))

	// Plan indeterminate error must never be retried even on 503.
	_, err = apiClient.ApplyPlan(ctx, "pln_indeterminate", req)
	require.Error(t, err)
	assert.True(t, client.IsPlanIndeterminate(err))
	assert.False(t, client.IsPlanConflict(err))
	assert.Equal(t, int32(1), applyAttempts.Load(), "plan_indeterminate must never be blindly retried")
}

func TestApplyPlanFolderCacheInvalidationAllScopes(t *testing.T) {
	var listCalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/v1/healthz":
			writeJSON(t, writer, http.StatusOK, client.HealthResponse{
				Status:       "ok",
				Listener:     client.ListenerAdmin,
				Version:      "0.5.0",
				Capabilities: []string{client.CapabilityPlans},
			})
		case request.Method == http.MethodGet && request.URL.Path == "/v1/projects/app/envs/prod/secrets":
			listCalls.Add(1)
			writeJSON(t, writer, http.StatusOK, client.ListSecretsResponse{
				Project:     "app",
				Environment: "prod",
				Path:        request.URL.Query().Get("path"),
				Secrets:     []client.SecretItem{},
			})
		case request.Method == http.MethodPost && request.URL.Path == "/v1/plans/pln_1/apply":
			writeJSON(t, writer, http.StatusOK, client.PlanApplyResponse{
				PlanID:  "pln_1",
				Status:  client.PlanApplyStatusApplied,
				Deleted: true,
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	apiClient, err := client.New(server.URL,
		client.WithHTTPClient(server.Client()),
		client.WithToken("admin-tok"),
		client.WithFolderCache(true),
	)
	require.NoError(t, err)
	ctx := context.Background()

	cases := []struct {
		name      string
		cachePath string
		request   client.PlanRequest
	}{
		{
			name:      "secret delete",
			cachePath: "/db",
			request: client.PlanRequest{
				Operation:    client.PlanOperationSecretDelete,
				SecretDelete: &client.PlanSecretDeleteInput{Project: "app", Environment: "prod", Path: "/db", Name: "KEY"},
			},
		},
		{
			name:      "secret rollback",
			cachePath: "/db",
			request: client.PlanRequest{
				Operation:      client.PlanOperationSecretRollback,
				SecretRollback: &client.PlanSecretRollbackInput{Project: "app", Environment: "prod", Path: "/db", Name: "KEY", TargetVersion: 1},
			},
		},
		{
			name:      "folder delete non-recursive",
			cachePath: "/db",
			request: client.PlanRequest{
				Operation:    client.PlanOperationFolderDelete,
				FolderDelete: &client.PlanFolderDeleteInput{Project: "app", Environment: "prod", Path: "/db", Recursive: false},
			},
		},
		{
			name:      "folder delete recursive",
			cachePath: "/db/child",
			request: client.PlanRequest{
				Operation:    client.PlanOperationFolderDelete,
				FolderDelete: &client.PlanFolderDeleteInput{Project: "app", Environment: "prod", Path: "/db", Recursive: true},
			},
		},
		{
			name:      "environment delete",
			cachePath: "/db",
			request: client.PlanRequest{
				Operation:         client.PlanOperationEnvironmentDelete,
				EnvironmentDelete: &client.PlanEnvironmentDeleteInput{Project: "app", Environment: "prod"},
			},
		},
		{
			name:      "project delete",
			cachePath: "/db",
			request: client.PlanRequest{
				Operation:     client.PlanOperationProjectDelete,
				ProjectDelete: &client.PlanProjectDeleteInput{Project: "app"},
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			apiClient.InvalidateFolderCache("", "", "")
			before := listCalls.Load()
			_, err := apiClient.ListSecrets(ctx, "app", "prod", testCase.cachePath, false, true)
			require.NoError(t, err)
			assert.Equal(t, before+1, listCalls.Load())

			_, err = apiClient.ApplyPlan(ctx, "pln_1", testCase.request)
			require.NoError(t, err)

			_, err = apiClient.ListSecrets(ctx, "app", "prod", testCase.cachePath, false, true)
			require.NoError(t, err)
			assert.Equal(t, before+2, listCalls.Load(), "cache must be invalidated")
		})
	}
}

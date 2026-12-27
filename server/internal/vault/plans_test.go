// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(delta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(delta)
}

type faultInjectingStore struct {
	base storage.Store

	mu          sync.Mutex
	putCount    int
	deleteCount int
	failPutAt   int
	failDelAt   int
	failErr     error
	onPut       func(key string, data []byte)
}

func newFaultInjectingStore(base storage.Store) *faultInjectingStore {
	return &faultInjectingStore{
		base:    base,
		failErr: errors.New("injected storage I/O failure"),
	}
}

func (s *faultInjectingStore) Driver() string { return s.base.Driver() }

func (s *faultInjectingStore) Bucket() string { return s.base.Bucket() }

func (s *faultInjectingStore) Prefix() string { return s.base.Prefix() }

func (s *faultInjectingStore) Ping(ctx context.Context) error { return s.base.Ping(ctx) }

func (s *faultInjectingStore) Get(ctx context.Context, key string) ([]byte, error) {
	return s.base.Get(ctx, key)
}

func (s *faultInjectingStore) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	return s.base.List(ctx, prefix)
}

func (s *faultInjectingStore) Put(ctx context.Context, key string, data []byte, contentType string) error {
	s.mu.Lock()
	s.putCount++
	count := s.putCount
	failAt := s.failPutAt
	failErr := s.failErr
	onPut := s.onPut
	s.mu.Unlock()

	if failAt > 0 && count == failAt {
		return failErr
	}
	if err := s.base.Put(ctx, key, data, contentType); err != nil {
		return err
	}
	if onPut != nil {
		onPut(key, bytes.Clone(data))
	}
	return nil
}

func (s *faultInjectingStore) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	s.deleteCount++
	count := s.deleteCount
	failAt := s.failDelAt
	failErr := s.failErr
	s.mu.Unlock()

	if failAt > 0 && count == failAt {
		return failErr
	}
	return s.base.Delete(ctx, key)
}

func snapshotStorage(t *testing.T, store storage.Store) map[string][]byte {
	t.Helper()
	ctx := context.Background()
	objects, err := store.List(ctx, "")
	require.NoError(t, err)
	snapshot := make(map[string][]byte, len(objects))
	for _, info := range objects {
		data, getErr := store.Get(ctx, info.Key)
		require.NoError(t, getErr)
		snapshot[info.Key] = bytes.Clone(data)
	}
	return snapshot
}

func assertStorageSnapshotsEqual(t *testing.T, before, after map[string][]byte, contextMsg string) {
	t.Helper()
	beforeKeys := slices.Sorted(maps.Keys(before))
	afterKeys := slices.Sorted(maps.Keys(after))
	require.Equal(t, beforeKeys, afterKeys, "storage object keys changed during %s", contextMsg)
	for _, key := range beforeKeys {
		assert.Equal(t, before[key], after[key], "storage object %q bytes changed during %s", key, contextMsg)
	}
}

func openPlanTestVault(t *testing.T, store storage.Store, clock *fakeClock) (*vault.Vault, *vault.Caller) {
	t.Helper()
	var cfg config.Config
	cfg.ApplyDefaults()
	cfg.Storage.Driver = "memory"
	cfg.Storage.KEK = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg.Storage.KEKID = "kek-plan-test"
	cfg.Auth.BootstrapAdminToken = "bvd_admin_plan_test_token"

	opts := vault.Options{
		Config:  cfg,
		Store:   store,
		Version: "test",
	}
	if clock != nil {
		opts.Now = clock.Now
	}
	v, err := vault.Open(context.Background(), opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Close(context.Background()) })

	adminCaller, err := v.AuthenticateBearer(context.Background(), cfg.Auth.BootstrapAdminToken, model.ListenerAdmin, "127.0.0.1")
	require.NoError(t, err)
	return v, adminCaller
}

func TestPlansAllOperationsPreviewApplyAndSnapshotInvariance(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clock := newFakeClock(time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC))
	baseStore := storage.NewMemoryStore("plans-test")
	v, admin := openPlanTestVault(t, baseStore, clock)

	_, err := v.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod", "staging"},
	})
	require.NoError(t, err)
	_, err = v.CreateFolder(ctx, admin, "app", "prod", "/db/nested")
	require.NoError(t, err)

	// 1. secret.put preview must be deterministic, redacted, and leave storage identical.
	sentinelSecret := "PLAN_SENTINEL_SECRET_VALUE_9991"
	sentinelDigest := model.DigestBytes([]byte(sentinelSecret))
	putReq := model.PlanRequest{
		Operation: model.PlanOperationSecretPut,
		SecretPut: &model.PlanSecretPutInput{
			Project:       "app",
			Environment:   "prod",
			Path:          "/db",
			Name:          "PASSWORD",
			Value:         sentinelSecret,
			Encoding:      model.EncodingUTF8,
			ContentType:   "text/plain",
			Notes:         "initial password",
			CreateFolders: true,
		},
	}

	beforePreview := snapshotStorage(t, baseStore)
	preview1, err := v.CreatePlan(ctx, admin, putReq)
	require.NoError(t, err)
	afterPreview := snapshotStorage(t, baseStore)
	assertStorageSnapshotsEqual(t, beforePreview, afterPreview, "secret.put preview")

	clock.Advance(time.Second)
	preview2, err := v.CreatePlan(ctx, admin, putReq)
	require.NoError(t, err)
	assert.NotEqual(t, preview1.PlanID, preview2.PlanID)

	// Normalize dynamic fields and assert deterministic preview.
	p1Norm, p2Norm := preview1, preview2
	p1Norm.PlanID, p2Norm.PlanID = "", ""
	p1Norm.CreatedAt, p2Norm.CreatedAt = time.Time{}, time.Time{}
	p1Norm.ExpiresAt, p2Norm.ExpiresAt = nil, nil
	assert.Equal(t, p1Norm, p2Norm)

	assert.Equal(t, "create", preview1.Action)
	assert.Equal(t, "app/prod/db/PASSWORD", preview1.Target.Resource)
	assert.Equal(t, model.PlanRiskMedium, preview1.Risk)
	assert.Equal(t, model.PrivilegeEscalationFalse, preview1.PrivilegeEscalation)
	assert.True(t, preview1.RequiresApproval)
	assert.False(t, preview1.NoOp)

	// Sentinel value and SHA-256 digest must never appear in preview output or audit events.
	previewStr := fmt.Sprintf("%+v", preview1)
	assert.NotContains(t, previewStr, sentinelSecret)
	assert.NotContains(t, previewStr, sentinelDigest)

	// Apply secret.put plan.
	appliedPut, err := v.ApplyPlan(ctx, admin, preview1.PlanID, putReq)
	require.NoError(t, err)
	assert.Equal(t, model.PlanApplyStatusApplied, appliedPut.Status)
	assert.Equal(t, "created", appliedPut.Action)
	assert.False(t, appliedPut.Replayed)
	require.NotNil(t, appliedPut.Secret)
	assert.Equal(t, 1, appliedPut.Secret.Version)
	assert.Empty(t, appliedPut.Secret.SHA256, "apply receipt must not expose reusable SHA-256 value digest")

	// Identical authorized retry returns recorded receipt with Replayed=true and zero extra writes.
	beforeReplay := snapshotStorage(t, baseStore)
	replayedPut, err := v.ApplyPlan(ctx, admin, preview1.PlanID, putReq)
	require.NoError(t, err)
	afterReplay := snapshotStorage(t, baseStore)
	assertStorageSnapshotsEqual(t, beforeReplay, afterReplay, "secret.put receipt replay")
	assert.True(t, replayedPut.Replayed)
	assert.Equal(t, 1, replayedPut.Secret.Version)
	assert.Empty(t, replayedPut.Secret.SHA256, "replayed receipt must not expose reusable SHA-256 value digest")

	// Update secret to v2 so we can test rollback.
	_, err = v.PutSecret(ctx, admin, "app", "prod", "PASSWORD", model.PutSecretRequest{
		Path:     "/db",
		Value:    "second-value",
		Encoding: model.EncodingUTF8,
	})
	require.NoError(t, err)

	// 2. secret.rollback no-op (target_version == current_version) performs zero writes.
	noOpRollbackReq := model.PlanRequest{
		Operation: model.PlanOperationSecretRollback,
		SecretRollback: &model.PlanSecretRollbackInput{
			Project:       "app",
			Environment:   "prod",
			Path:          "/db",
			Name:          "PASSWORD",
			TargetVersion: 2,
		},
	}
	noOpRollbackPreview, err := v.CreatePlan(ctx, admin, noOpRollbackReq)
	require.NoError(t, err)
	assert.True(t, noOpRollbackPreview.NoOp)
	assert.False(t, noOpRollbackPreview.RequiresApproval)
	beforeNoOp := snapshotStorage(t, baseStore)
	noOpRollbackApplied, err := v.ApplyPlan(ctx, admin, noOpRollbackPreview.PlanID, noOpRollbackReq)
	require.NoError(t, err)
	afterNoOp := snapshotStorage(t, baseStore)
	assertStorageSnapshotsEqual(t, beforeNoOp, afterNoOp, "no-op secret.rollback")
	assert.Equal(t, model.PlanApplyStatusNoOp, noOpRollbackApplied.Status)
	require.NotNil(t, noOpRollbackApplied.Secret)
	assert.Empty(t, noOpRollbackApplied.Secret.SHA256, "no-op rollback receipt must not expose reusable SHA-256 value digest")

	// Real rollback to v1 -> creates v3.
	rollbackReq := model.PlanRequest{
		Operation: model.PlanOperationSecretRollback,
		SecretRollback: &model.PlanSecretRollbackInput{
			Project:       "app",
			Environment:   "prod",
			Path:          "/db",
			Name:          "PASSWORD",
			TargetVersion: 1,
		},
	}
	rollbackPreview, err := v.CreatePlan(ctx, admin, rollbackReq)
	require.NoError(t, err)
	assert.Equal(t, "rollback", rollbackPreview.Action)
	rollbackApplied, err := v.ApplyPlan(ctx, admin, rollbackPreview.PlanID, rollbackReq)
	require.NoError(t, err)
	require.NotNil(t, rollbackApplied.Secret)
	assert.Equal(t, 3, rollbackApplied.Secret.Version)
	assert.Empty(t, rollbackApplied.Secret.SHA256, "rollback receipt must not expose reusable SHA-256 value digest")

	// 3. secret.delete preview and apply.
	deleteSecretReq := model.PlanRequest{
		Operation: model.PlanOperationSecretDelete,
		SecretDelete: &model.PlanSecretDeleteInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/db",
			Name:        "PASSWORD",
		},
	}
	beforeDelSecretPreview := snapshotStorage(t, baseStore)
	delSecretPreview, err := v.CreatePlan(ctx, admin, deleteSecretReq)
	require.NoError(t, err)
	assertStorageSnapshotsEqual(t, beforeDelSecretPreview, snapshotStorage(t, baseStore), "secret.delete preview")
	assert.Equal(t, model.PlanRiskHigh, delSecretPreview.Risk)
	assert.Equal(t, 1, delSecretPreview.AffectedCounts.Secrets)

	delSecretApplied, err := v.ApplyPlan(ctx, admin, delSecretPreview.PlanID, deleteSecretReq)
	require.NoError(t, err)
	assert.True(t, delSecretApplied.Deleted)

	// 4. folder.delete non-recursive blocked on non-empty folder, then recursive succeeds.
	blockedFolderReq := model.PlanRequest{
		Operation: model.PlanOperationFolderDelete,
		FolderDelete: &model.PlanFolderDeleteInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/db",
			Recursive:   false,
		},
	}
	blockedFolderPreview, err := v.CreatePlan(ctx, admin, blockedFolderReq)
	require.NoError(t, err)
	assert.True(t, blockedFolderPreview.Blocked)
	assert.Empty(t, blockedFolderPreview.PlanID)
	assert.Nil(t, blockedFolderPreview.ExpiresAt)
	assert.False(t, blockedFolderPreview.RequiresApproval)

	recursiveFolderReq := model.PlanRequest{
		Operation: model.PlanOperationFolderDelete,
		FolderDelete: &model.PlanFolderDeleteInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/db",
			Recursive:   true,
		},
	}
	recFolderPreview, err := v.CreatePlan(ctx, admin, recursiveFolderReq)
	require.NoError(t, err)
	assert.False(t, recFolderPreview.Blocked)
	assert.Equal(t, 2, recFolderPreview.AffectedCounts.Folders)
	recFolderApplied, err := v.ApplyPlan(ctx, admin, recFolderPreview.PlanID, recursiveFolderReq)
	require.NoError(t, err)
	assert.True(t, recFolderApplied.Deleted)

	// 5. environment.delete preview & apply (and stale-child detection).
	envDeleteReq := model.PlanRequest{
		Operation: model.PlanOperationEnvironmentDelete,
		EnvironmentDelete: &model.PlanEnvironmentDeleteInput{
			Project:     "app",
			Environment: "staging",
		},
	}
	envPreview, err := v.CreatePlan(ctx, admin, envDeleteReq)
	require.NoError(t, err)
	assert.Equal(t, 1, envPreview.AffectedCounts.Environments)

	// Add a child secret to staging after preview -> stale plan MUST be rejected with ErrPlanConflict.
	_, err = v.PutSecret(ctx, admin, "app", "staging", "NEW_CHILD", model.PutSecretRequest{
		Path:     "/",
		Value:    "child-val",
		Encoding: model.EncodingUTF8,
	})
	require.NoError(t, err)
	beforeStaleEnv := snapshotStorage(t, baseStore)
	_, err = v.ApplyPlan(ctx, admin, envPreview.PlanID, envDeleteReq)
	require.ErrorIs(t, err, model.ErrPlanConflict)
	assertStorageSnapshotsEqual(t, beforeStaleEnv, snapshotStorage(t, baseStore), "stale env.delete apply")

	// Fresh preview includes the new child and applies cleanly.
	envPreview2, err := v.CreatePlan(ctx, admin, envDeleteReq)
	require.NoError(t, err)
	assert.Equal(t, 1, envPreview2.AffectedCounts.Secrets)
	envApplied, err := v.ApplyPlan(ctx, admin, envPreview2.PlanID, envDeleteReq)
	require.NoError(t, err)
	assert.True(t, envApplied.Deleted)

	// 6. project.delete preview & apply.
	projDeleteReq := model.PlanRequest{
		Operation: model.PlanOperationProjectDelete,
		ProjectDelete: &model.PlanProjectDeleteInput{
			Project: "app",
		},
	}
	projPreview, err := v.CreatePlan(ctx, admin, projDeleteReq)
	require.NoError(t, err)
	assert.Equal(t, 1, projPreview.AffectedCounts.Projects)
	assert.Equal(t, 1, projPreview.AffectedCounts.Environments)
	projApplied, err := v.ApplyPlan(ctx, admin, projPreview.PlanID, projDeleteReq)
	require.NoError(t, err)
	assert.True(t, projApplied.Deleted)

	// Verify audit separated plan.preview and plan.apply and contains zero sentinel leaks.
	auditPage, err := v.QueryAudit(ctx, admin, model.AuditFilter{Limit: 200})
	require.NoError(t, err)
	previewAudits := 0
	applyAudits := 0
	for _, ev := range auditPage.Events {
		if ev.Action == "plan.preview" {
			previewAudits++
		}
		if ev.Action == "plan.apply" {
			applyAudits++
		}
		assert.NotContains(t, ev.Detail, sentinelSecret)
		assert.NotContains(t, ev.Detail, sentinelDigest)
	}
	assert.GreaterOrEqual(t, previewAudits, 6)
	assert.GreaterOrEqual(t, applyAudits, 6)
}

func TestIdentityApplyDisabledSingleWriteEscalationAndAmbiguity(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clock := newFakeClock(time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC))
	baseStore := storage.NewMemoryStore("plans-test")
	spyStore := newFaultInjectingStore(baseStore)
	v, admin := openPlanTestVault(t, spyStore, clock)

	var identityPutCount atomic.Int32
	spyStore.onPut = func(key string, _ []byte) {
		if key == model.IdentityObjectKey("disabled-svc") {
			identityPutCount.Add(1)
		}
	}

	// Create a disabled identity via plan: must persist Disabled=true in a SINGLE write.
	disabledTrue := true
	createDisabledReq := model.PlanRequest{
		Operation: model.PlanOperationIdentityApply,
		IdentityApply: &model.PlanIdentityApplyInput{
			ID:           "disabled-svc",
			Name:         "disabled-svc",
			AuthType:     model.AuthTypeUniversal,
			Disabled:     &disabledTrue,
			NetworkScope: model.NetworkScopePrivateOnly,
			Policies: []model.PolicyRule{
				{Effect: model.PolicyEffectAllow, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/cfg"}, Actions: []model.Action{model.ActionRead}},
			},
		},
	}

	preview, err := v.CreatePlan(ctx, admin, createDisabledReq)
	require.NoError(t, err)
	assert.Equal(t, int32(0), identityPutCount.Load(), "preview must not write identity")

	applied, err := v.ApplyPlan(ctx, admin, preview.PlanID, createDisabledReq)
	require.NoError(t, err)
	require.NotNil(t, applied.Identity)
	assert.True(t, applied.Identity.Disabled)
	assert.Equal(t, int32(1), identityPutCount.Load(), "disabled identity must be committed in a single write, never active transiently")

	// No-op re-apply produces NoOp=true and performs zero writes.
	noOpPreview, err := v.CreatePlan(ctx, admin, createDisabledReq)
	require.NoError(t, err)
	assert.True(t, noOpPreview.NoOp)
	assert.Equal(t, model.PlanRiskLow, noOpPreview.Risk)
	assert.Equal(t, model.PrivilegeEscalationFalse, noOpPreview.PrivilegeEscalation)
	beforeNoOp := snapshotStorage(t, baseStore)
	noOpApplied, err := v.ApplyPlan(ctx, admin, noOpPreview.PlanID, createDisabledReq)
	require.NoError(t, err)
	assert.Equal(t, model.PlanApplyStatusNoOp, noOpApplied.Status)
	assertStorageSnapshotsEqual(t, beforeNoOp, snapshotStorage(t, baseStore), "no-op identity.apply")

	// Escalation: re-enabling + public network scope + longer TTL + broader policy.
	disabledFalse := false
	escalatedReq := model.PlanRequest{
		Operation: model.PlanOperationIdentityApply,
		IdentityApply: &model.PlanIdentityApplyInput{
			ID:              "disabled-svc",
			Name:            "disabled-svc",
			AuthType:        model.AuthTypeUniversal,
			Disabled:        &disabledFalse,
			NetworkScope:    model.NetworkScopeAny,
			TokenTTLSeconds: 7200,
			MaxTTLSeconds:   14400,
			Policies: []model.PolicyRule{
				{Effect: model.PolicyEffectAllow, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/cfg"}, Actions: []model.Action{model.ActionRead, model.ActionWrite}},
			},
		},
	}
	escPreview, err := v.CreatePlan(ctx, admin, escalatedReq)
	require.NoError(t, err)
	assert.Equal(t, model.PrivilegeEscalationTrue, escPreview.PrivilegeEscalation)
	assert.Equal(t, model.PlanRiskHigh, escPreview.Risk)
	assert.NotEmpty(t, escPreview.EscalationReasons)

	// Incomparable policy change (swapping read on /cfg for write on /other) => unknown + high.
	incomparableReq := model.PlanRequest{
		Operation: model.PlanOperationIdentityApply,
		IdentityApply: &model.PlanIdentityApplyInput{
			ID:           "disabled-svc",
			Name:         "disabled-svc",
			AuthType:     model.AuthTypeUniversal,
			Disabled:     &disabledTrue,
			NetworkScope: model.NetworkScopePrivateOnly,
			Policies: []model.PolicyRule{
				{Effect: model.PolicyEffectAllow, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/other"}, Actions: []model.Action{model.ActionWrite}},
			},
		},
	}
	incPreview, err := v.CreatePlan(ctx, admin, incomparableReq)
	require.NoError(t, err)
	assert.Equal(t, model.PrivilegeEscalationUnknown, incPreview.PrivilegeEscalation)
	assert.Equal(t, model.PlanRiskHigh, incPreview.Risk)

	// Narrowing policy (adding explicit deny rule) => false + medium.
	narrowReq := model.PlanRequest{
		Operation: model.PlanOperationIdentityApply,
		IdentityApply: &model.PlanIdentityApplyInput{
			ID:           "disabled-svc",
			Name:         "disabled-svc",
			AuthType:     model.AuthTypeUniversal,
			Disabled:     &disabledTrue,
			NetworkScope: model.NetworkScopePrivateOnly,
			Policies: []model.PolicyRule{
				{Effect: model.PolicyEffectAllow, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/cfg"}, Actions: []model.Action{model.ActionRead}},
				{Effect: model.PolicyEffectDeny, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/cfg/SECRET"}, Actions: []model.Action{model.ActionRead}},
			},
		},
	}
	narrowPreview, err := v.CreatePlan(ctx, admin, narrowReq)
	require.NoError(t, err)
	assert.Equal(t, model.PrivilegeEscalationFalse, narrowPreview.PrivilegeEscalation)
	assert.Equal(t, model.PlanRiskMedium, narrowPreview.Risk)

	// Ambiguous name resolution: create two identities with identical Name and omit ID.
	_, err = v.CreateIdentity(ctx, admin, model.CreateIdentityRequest{ID: "dup-1", Name: "Shared Name", AuthType: model.AuthTypeUniversal})
	require.NoError(t, err)
	_, err = v.CreateIdentity(ctx, admin, model.CreateIdentityRequest{ID: "dup-2", Name: "Shared Name", AuthType: model.AuthTypeUniversal})
	require.NoError(t, err)

	_, err = v.CreatePlan(ctx, admin, model.PlanRequest{
		Operation: model.PlanOperationIdentityApply,
		IdentityApply: &model.PlanIdentityApplyInput{
			Name:     "Shared Name",
			AuthType: model.AuthTypeUniversal,
		},
	})
	require.ErrorIs(t, err, model.ErrInvalidInput)
	assert.Contains(t, err.Error(), "ambiguous")

	// Direct-vs-planned parity: updating an existing auth_type=admin identity with
	// explicit is_admin=false must remove admin privileges identically in both paths.
	_, err = v.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:       "admin-downgrade-direct",
		Name:     "admin-downgrade-direct",
		AuthType: model.AuthTypeAdmin,
	})
	require.NoError(t, err)
	isAdminFalse := false
	directDowngraded, err := v.UpdateIdentity(ctx, admin, "admin-downgrade-direct", model.UpdateIdentityRequest{
		IsAdmin: &isAdminFalse,
	})
	require.NoError(t, err)
	assert.False(t, directDowngraded.IsAdmin)

	_, err = v.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:       "admin-downgrade-planned",
		Name:     "admin-downgrade-planned",
		AuthType: model.AuthTypeAdmin,
	})
	require.NoError(t, err)
	plannedDowngradeReq := model.PlanRequest{
		Operation: model.PlanOperationIdentityApply,
		IdentityApply: &model.PlanIdentityApplyInput{
			ID:       "admin-downgrade-planned",
			Name:     "admin-downgrade-planned",
			AuthType: model.AuthTypeAdmin,
			IsAdmin:  false,
		},
	}
	downgradePreview, err := v.CreatePlan(ctx, admin, plannedDowngradeReq)
	require.NoError(t, err)
	assert.Equal(t, "update", downgradePreview.Action)
	assert.False(t, downgradePreview.NoOp)
	assert.Equal(t, model.PrivilegeEscalationFalse, downgradePreview.PrivilegeEscalation)
	downgradeApplied, err := v.ApplyPlan(ctx, admin, downgradePreview.PlanID, plannedDowngradeReq)
	require.NoError(t, err)
	require.NotNil(t, downgradeApplied.Identity)
	assert.False(t, downgradeApplied.Identity.IsAdmin)
}

func TestPlansExpiryEvictionCrossActorRestartRevocationAndUnauthorizedChildren(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clock := newFakeClock(time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC))
	baseStore := storage.NewMemoryStore("plans-test")
	v, admin := openPlanTestVault(t, baseStore, clock)

	_, err := v.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)
	_, err = v.CreateFolder(ctx, admin, "app", "prod", "/team/restricted")
	require.NoError(t, err)
	_, err = v.PutSecret(ctx, admin, "app", "prod", "HIDDEN_SECRET_NAME", model.PutSecretRequest{
		Path:     "/team/restricted",
		Value:    "topsecret",
		Encoding: model.EncodingUTF8,
	})
	require.NoError(t, err)

	// Create two non-admin identities: writer1 and writer2.
	w1, err := v.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:           "writer-1",
		Name:         "writer-1",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{Effect: model.PolicyEffectAllow, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/team/**"}, Actions: []model.Action{model.ActionWrite, model.ActionDelete}},
			{Effect: model.PolicyEffectDeny, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/team/restricted/**"}, Actions: []model.Action{model.ActionAll}},
		},
	})
	require.NoError(t, err)
	w2, err := v.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
		ID:           "writer-2",
		Name:         "writer-2",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		Policies: []model.PolicyRule{
			{Effect: model.PolicyEffectAllow, Projects: []string{"app"}, Environments: []string{"prod"}, Paths: []string{"/team/**"}, Actions: []model.Action{model.ActionWrite}},
		},
	})
	require.NoError(t, err)

	caller1 := &vault.Caller{Identity: &w1, Listener: model.ListenerWorkload, SourceIP: "127.0.0.1"}
	caller2 := &vault.Caller{Identity: &w2, Listener: model.ListenerWorkload, SourceIP: "127.0.0.1"}

	// Recursive folder delete preview with unauthorized child MUST reject without leaking child path or secret name!
	_, err = v.CreatePlan(ctx, caller1, model.PlanRequest{
		Operation: model.PlanOperationFolderDelete,
		FolderDelete: &model.PlanFolderDeleteInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/team",
			Recursive:   true,
		},
	})
	require.ErrorIs(t, err, model.ErrForbidden)
	assert.NotContains(t, err.Error(), "HIDDEN_SECRET_NAME")
	assert.NotContains(t, err.Error(), "/team/restricted")

	// Non-recursive folder delete preview shows blocked precondition WITHOUT leaking child count or names.
	blockedPreview, err := v.CreatePlan(ctx, caller1, model.PlanRequest{
		Operation: model.PlanOperationFolderDelete,
		FolderDelete: &model.PlanFolderDeleteInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/team",
			Recursive:   false,
		},
	})
	require.NoError(t, err)
	assert.True(t, blockedPreview.Blocked)
	blockedDump := fmt.Sprintf("%+v", blockedPreview)
	assert.NotContains(t, blockedDump, "HIDDEN_SECRET_NAME")
	assert.NotContains(t, blockedDump, "restricted")

	// Create a valid secret.put plan for caller1.
	putReq := model.PlanRequest{
		Operation: model.PlanOperationSecretPut,
		SecretPut: &model.PlanSecretPutInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/team",
			Name:        "API_KEY",
			Value:       "val-1",
			Encoding:    model.EncodingUTF8,
		},
	}
	plan, err := v.CreatePlan(ctx, caller1, putReq)
	require.NoError(t, err)

	snap := snapshotStorage(t, baseStore)

	// Cross-actor apply rejected.
	_, err = v.ApplyPlan(ctx, caller2, plan.PlanID, putReq)
	require.ErrorIs(t, err, model.ErrPlanConflict)
	assertStorageSnapshotsEqual(t, snap, snapshotStorage(t, baseStore), "cross-actor apply")

	// Cross-listener apply rejected.
	caller1AdminListener := &vault.Caller{Identity: &w1, Listener: model.ListenerAdmin, SourceIP: "127.0.0.1"}
	_, err = v.ApplyPlan(ctx, caller1AdminListener, plan.PlanID, putReq)
	require.ErrorIs(t, err, model.ErrPlanConflict)
	assertStorageSnapshotsEqual(t, snap, snapshotStorage(t, baseStore), "cross-listener apply")

	// Changed input (1-byte value change) rejected.
	changedReq := putReq
	changedInput := *putReq.SecretPut
	changedInput.Value = "val-2"
	changedReq.SecretPut = &changedInput
	_, err = v.ApplyPlan(ctx, caller1, plan.PlanID, changedReq)
	require.ErrorIs(t, err, model.ErrPlanConflict)
	assertStorageSnapshotsEqual(t, snap, snapshotStorage(t, baseStore), "changed-input apply")

	// Forged plan ID rejected.
	_, err = v.ApplyPlan(ctx, caller1, "pln_forged_does_not_exist", putReq)
	require.ErrorIs(t, err, model.ErrPlanConflict)
	assertStorageSnapshotsEqual(t, snap, snapshotStorage(t, baseStore), "forged plan apply")

	// Restart (new Vault instance over same storage) cannot replay plan from prior instance.
	vRestarted, _ := openPlanTestVault(t, baseStore, clock)
	_, err = vRestarted.ApplyPlan(ctx, caller1, plan.PlanID, putReq)
	require.ErrorIs(t, err, model.ErrPlanConflict)
	assertStorageSnapshotsEqual(t, snap, snapshotStorage(t, baseStore), "post-restart apply")

	// Fake-clock expiry after 5 minutes rejects apply.
	clock.Advance(5 * time.Minute)
	_, err = v.ApplyPlan(ctx, caller1, plan.PlanID, putReq)
	require.ErrorIs(t, err, model.ErrPlanConflict)
	assertStorageSnapshotsEqual(t, snap, snapshotStorage(t, baseStore), "expired plan apply")

	// Per-caller bounded eviction: create 70 plans; first plan must be evicted.
	firstPlan, err := v.CreatePlan(ctx, caller1, putReq)
	require.NoError(t, err)
	for range 70 {
		clock.Advance(time.Millisecond)
		_, err = v.CreatePlan(ctx, caller1, putReq)
		require.NoError(t, err)
	}
	_, err = v.ApplyPlan(ctx, caller1, firstPlan.PlanID, putReq)
	require.ErrorIs(t, err, model.ErrPlanConflict)
	assertStorageSnapshotsEqual(t, snap, snapshotStorage(t, baseStore), "evicted plan apply")

	// Completed-plan replay must reject if caller's effective scope changed even when
	// the caller still retains permission for the original operation.
	scopeChangePlan, err := v.CreatePlan(ctx, caller1, putReq)
	require.NoError(t, err)
	appliedOnce, err := v.ApplyPlan(ctx, caller1, scopeChangePlan.PlanID, putReq)
	require.NoError(t, err)
	assert.False(t, appliedOnce.Replayed)

	// Broaden writer-1 policy with an extra project while keeping write on app/prod/team/**.
	broadenedPolicies := append(slices.Clone(w1.Policies), model.PolicyRule{
		Effect:       model.PolicyEffectAllow,
		Projects:     []string{"other-project"},
		Environments: []string{"prod"},
		Paths:        []string{"/extra/**"},
		Actions:      []model.Action{model.ActionRead},
	})
	_, err = v.UpdateIdentity(ctx, admin, "writer-1", model.UpdateIdentityRequest{
		Policies: &broadenedPolicies,
	})
	require.NoError(t, err)

	snapAfterScopeChange := snapshotStorage(t, baseStore)
	_, err = v.ApplyPlan(ctx, caller1, scopeChangePlan.PlanID, putReq)
	require.ErrorIs(t, err, model.ErrPlanConflict)
	assertStorageSnapshotsEqual(t, snapAfterScopeChange, snapshotStorage(t, baseStore), "replay after scope change")

	// Permission revocation between preview and apply fails closed inside critical section.
	freshPlan, err := v.CreatePlan(ctx, caller1, putReq)
	require.NoError(t, err)
	emptyPolicies := []model.PolicyRule{}
	_, err = v.UpdateIdentity(ctx, admin, "writer-1", model.UpdateIdentityRequest{
		Policies: &emptyPolicies,
	})
	require.NoError(t, err)
	snapAfterRevoke := snapshotStorage(t, baseStore)
	_, err = v.ApplyPlan(ctx, caller1, freshPlan.PlanID, putReq)
	require.ErrorIs(t, err, model.ErrForbidden)
	assertStorageSnapshotsEqual(t, snapAfterRevoke, snapshotStorage(t, baseStore), "revoked-permission apply")
}

func TestPlansConcurrentApplyCommitsExactlyOnce(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clock := newFakeClock(time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC))
	baseStore := storage.NewMemoryStore("plans-test")
	v, admin := openPlanTestVault(t, baseStore, clock)

	_, err := v.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)

	req := model.PlanRequest{
		Operation: model.PlanOperationSecretPut,
		SecretPut: &model.PlanSecretPutInput{
			Project:     "app",
			Environment: "prod",
			Path:        "/",
			Name:        "CONCURRENT_KEY",
			Value:       "exactly-once",
			Encoding:    model.EncodingUTF8,
		},
	}
	preview, err := v.CreatePlan(ctx, admin, req)
	require.NoError(t, err)

	const workers = 16
	results := make([]model.PlanApplyResponse, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for idx := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = v.ApplyPlan(ctx, admin, preview.PlanID, req)
		}(idx)
	}
	close(start)
	wg.Wait()

	freshCount := 0
	replayedCount := 0
	for idx := range workers {
		require.NoError(t, errs[idx])
		assert.Equal(t, model.PlanApplyStatusApplied, results[idx].Status)
		require.NotNil(t, results[idx].Secret)
		assert.Equal(t, 1, results[idx].Secret.Version, "must commit only once at v1")
		if results[idx].Replayed {
			replayedCount++
		} else {
			freshCount++
		}
	}
	assert.Equal(t, 1, freshCount, "exactly one goroutine must perform the live commit")
	assert.Equal(t, workers-1, replayedCount, "all other competing applies must receive recorded receipts")

	// Confirm only 1 version exists in the vault.
	versions, err := v.ListSecretVersions(ctx, admin, "app", "prod", "/", "CONCURRENT_KEY", false)
	require.NoError(t, err)
	assert.Equal(t, 1, versions.CurrentVersion)
	assert.Len(t, versions.Versions, 1)
}

func TestPlansFaultInjectionIndeterminateCommitNeverBlindlyReplays(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clock := newFakeClock(time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC))
	baseStore := storage.NewMemoryStore("plans-test")
	faultStore := newFaultInjectingStore(baseStore)
	v, admin := openPlanTestVault(t, faultStore, clock)

	_, err := v.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "app",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)
	_, err = v.PutSecret(ctx, admin, "app", "prod", "A_SECRET", model.PutSecretRequest{Path: "/", Value: "a"})
	require.NoError(t, err)
	_, err = v.PutSecret(ctx, admin, "app", "prod", "B_SECRET", model.PutSecretRequest{Path: "/", Value: "b"})
	require.NoError(t, err)

	delProjReq := model.PlanRequest{
		Operation:     model.PlanOperationProjectDelete,
		ProjectDelete: &model.PlanProjectDeleteInput{Project: "app"},
	}
	preview, err := v.CreatePlan(ctx, admin, delProjReq)
	require.NoError(t, err)
	assert.Equal(t, 2, preview.AffectedCounts.Secrets)

	// Fail on the 2nd storage Delete (after A_SECRET was deleted, before B_SECRET and project meta).
	faultStore.mu.Lock()
	faultStore.deleteCount = 0
	faultStore.failDelAt = 2
	faultStore.mu.Unlock()

	_, err = v.ApplyPlan(ctx, admin, preview.PlanID, delProjReq)
	require.ErrorIs(t, err, model.ErrPlanIndeterminate)

	// Clear fault injection and retry same plan ID: MUST return ErrPlanIndeterminate WITHOUT touching storage!
	faultStore.mu.Lock()
	faultStore.failDelAt = 0
	faultStore.mu.Unlock()

	snapAfterPartial := snapshotStorage(t, baseStore)
	_, err = v.ApplyPlan(ctx, admin, preview.PlanID, delProjReq)
	require.ErrorIs(t, err, model.ErrPlanIndeterminate)
	assertStorageSnapshotsEqual(t, snapAfterPartial, snapshotStorage(t, baseStore), "retry after indeterminate commit")

	// Verify in-memory state reconciled partial deletion: A_SECRET is gone, B_SECRET remains.
	listed, err := v.ListSecrets(ctx, admin, "app", "prod", "/", false, false)
	require.NoError(t, err)
	require.Len(t, listed.Secrets, 1)
	assert.Equal(t, "B_SECRET", listed.Secrets[0].Name)

	// Replanning sees the reconciled state (1 remaining secret) and succeeds cleanly.
	freshPreview, err := v.CreatePlan(ctx, admin, delProjReq)
	require.NoError(t, err)
	assert.Equal(t, 1, freshPreview.AffectedCounts.Secrets)
	applied, err := v.ApplyPlan(ctx, admin, freshPreview.PlanID, delProjReq)
	require.NoError(t, err)
	assert.True(t, applied.Deleted)
}

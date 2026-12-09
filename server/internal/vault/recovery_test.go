// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
)

var errInjectedStorageFailure = errors.New("injected storage failure")

// faultyStore fails the Nth Put or Delete deterministically, so a half-finished rekey or
// restore can be inspected from a freshly opened vault over the same storage.
type faultyStore struct {
	storage.Store

	putCalls    atomic.Int64
	deleteCalls atomic.Int64
	failPutAt   int64
	failDelete  int64
}

func newFaultyStore(inner storage.Store) *faultyStore {
	return &faultyStore{Store: inner}
}

func (s *faultyStore) failOnPutNumber(n int64) {
	s.putCalls.Store(0)
	s.failPutAt = n
}

func (s *faultyStore) failOnDeleteNumber(n int64) {
	s.deleteCalls.Store(0)
	s.failDelete = n
}

func (s *faultyStore) clearFailures() {
	s.failPutAt = 0
	s.failDelete = 0
}

func (s *faultyStore) Put(ctx context.Context, key string, data []byte, contentType string) error {
	if attempt := s.putCalls.Add(1); s.failPutAt > 0 && attempt == s.failPutAt {
		return fmt.Errorf("%w: put %q", errInjectedStorageFailure, key)
	}
	return s.Store.Put(ctx, key, data, contentType)
}

func (s *faultyStore) Delete(ctx context.Context, key string) error {
	if attempt := s.deleteCalls.Add(1); s.failDelete > 0 && attempt == s.failDelete {
		return fmt.Errorf("%w: delete %q", errInjectedStorageFailure, key)
	}
	return s.Store.Delete(ctx, key)
}

type seededRecord struct {
	project     string
	environment string
	path        string
	name        string
	value       string
}

func seedRecords(t *testing.T, vaultEngine *Vault, admin *Caller) []seededRecord {
	t.Helper()
	ctx := context.Background()

	records := []seededRecord{
		{project: "alpha", environment: "prod", path: "/db", name: "DB_URL", value: "postgres://alpha-prod"},
		{project: "alpha", environment: "prod", path: "/api", name: "API_KEY", value: "alpha-prod-api"},
		{project: "alpha", environment: "dev", path: "/", name: "TOKEN", value: "alpha-dev-token"},
		{project: "beta", environment: "prod", path: "/svc", name: "SERVICE_SECRET", value: "beta-prod-service"},
		{project: "beta", environment: "prod", path: "/svc", name: "SERVICE_PEPPER", value: "beta-prod-pepper"},
	}

	for _, project := range []struct {
		slug         string
		environments []string
	}{
		{slug: "alpha", environments: []string{"prod", "dev"}},
		{slug: "beta", environments: []string{"prod"}},
	} {
		_, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
			Slug:         project.slug,
			Environments: project.environments,
		})
		require.NoError(t, err, "CreateProject %q", project.slug)
	}

	for _, record := range records {
		_, err := vaultEngine.PutSecret(ctx, admin, record.project, record.environment, record.name, model.PutSecretRequest{
			Path:          record.path,
			Value:         record.value,
			CreateFolders: true,
		})
		require.NoError(t, err, "PutSecret %q", record.name)
	}

	for _, identityID := range []string{"agent-one", "agent-two", "agent-three"} {
		_, err := vaultEngine.CreateIdentity(ctx, admin, model.CreateIdentityRequest{
			ID:           identityID,
			Name:         identityID,
			AuthType:     model.AuthTypeUniversal,
			NetworkScope: model.NetworkScopeAny,
			Policies: []model.PolicyRule{{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"alpha"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead},
			}},
		})
		require.NoError(t, err, "CreateIdentity %q", identityID)
	}

	return records
}

// assertRecordsReadable reopens the vault over the same storage with kekHex and checks
// that every seeded record still decrypts. Opening the vault at all is most of the
// assertion: hydration fails hard on any object the persisted keyring cannot decrypt,
// so a store holding objects from more than one key generation would not open.
//
// expectedValues is non-nil only where the operation is value-preserving. An
// interrupted restore legitimately leaves some records at their pre-restore value until
// it is re-run; what must never happen is that they become unreadable.
func assertRecordsReadable(t *testing.T, store storage.Store, kekHex string, records []seededRecord, expectedValues bool) {
	t.Helper()
	ctx := context.Background()

	reopened, admin := openTestVault(t, store, kekHex, nil)
	defer func() { _ = reopened.Close(ctx) }()

	for _, record := range records {
		item, err := reopened.GetSecret(ctx, admin, record.project, record.environment, record.path, record.name, "")
		require.NoError(t, err, "GetSecret %q after interrupted operation", record.name)
		assert.NotEmpty(t, item.Value, "secret %q decrypted to nothing", record.name)
		if expectedValues {
			assert.Equal(t, record.value, item.Value, "secret %q changed", record.name)
		}
	}

	for _, identityID := range []string{"agent-one", "agent-two", "agent-three"} {
		identity, err := reopened.GetIdentity(ctx, admin, identityID)
		require.NoError(t, err, "GetIdentity %q after interrupted operation", identityID)
		assert.Equal(t, identityID, identity.ID)
	}
}

func TestRekeyKeyringWriteFailureLeavesVaultOnTheOldKey(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("rekey-keyring"))
	kekHex := testKEKHex(t)
	newKEKHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	// Fail the very first write of the rekey, which is the keyring itself. Nothing has
	// been committed, so the vault must still open under the original KEK.
	store.failOnPutNumber(1)
	_, err := vaultEngine.Rekey(ctx, admin, model.RekeyRequest{
		NewKEK:    newKEKHex,
		NewKEKID:  "kek-attempted",
		RewrapAll: true,
	})
	require.ErrorIs(t, err, errInjectedStorageFailure)
	store.clearFailures()
	require.NoError(t, vaultEngine.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

func TestRekeyInterruptedRewrapLeavesEveryRecordReadable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("rekey-rewrap"))
	kekHex := testKEKHex(t)
	newKEKHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	// Fail partway through the rewrap: the keyring write (1) has landed and several
	// objects have been rewritten under the rotated DEKs, leaving the store holding a
	// mixture of generations.
	store.failOnPutNumber(5)
	_, err := vaultEngine.Rekey(ctx, admin, model.RekeyRequest{
		NewKEK:    newKEKHex,
		NewKEKID:  "kek-rotated",
		RewrapAll: true,
	})
	require.ErrorIs(t, err, ErrRewrapIncomplete)
	store.clearFailures()
	require.NoError(t, vaultEngine.Close(ctx))

	// The keyring committed before any object was rewritten, so the new KEK opens the
	// vault and the retained DEKs read whatever was not rewritten.
	assertRecordsReadable(t, store, newKEKHex, records, true)

	// Re-running the rekey finishes the work, and afterwards nothing is retained.
	resumed, resumedAdmin := openTestVault(t, store, newKEKHex, nil)
	response, err := resumed.Rekey(ctx, resumedAdmin, model.RekeyRequest{
		NewKEK:    newKEKHex,
		NewKEKID:  "kek-rotated-again",
		RewrapAll: true,
	})
	require.NoError(t, err)
	assert.Positive(t, response.RewrappedCount)
	assert.Equal(t, 0, resumed.keyring.RetiredGenerationCount(), "a completed rewrap drops retained keys")
	require.NoError(t, resumed.Close(ctx))

	assertRecordsReadable(t, store, newKEKHex, records, true)
}

func TestRestoreObjectWriteFailureLeavesVaultReadable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("restore-objects"))
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	bundle, err := vaultEngine.ExportBackup(ctx, admin)
	require.NoError(t, err)

	// Change the live state so the bundle and the store genuinely differ, and add a
	// record the snapshot does not contain so the restore has something to prune.
	_, err = vaultEngine.PutSecret(ctx, admin, "alpha", "prod", "DB_URL", model.PutSecretRequest{
		Path:  "/db",
		Value: "postgres://changed-after-backup",
	})
	require.NoError(t, err)
	_, err = vaultEngine.PutSecret(ctx, admin, "alpha", "prod", "ADDED_AFTER_BACKUP", model.PutSecretRequest{
		Path:          "/extra",
		Value:         "added-after-backup",
		CreateFolders: true,
	})
	require.NoError(t, err)

	// Fail the second write of the restore: the keyring (1) has committed and object
	// writing is under way.
	store.failOnPutNumber(2)
	err = vaultEngine.RestoreBackup(ctx, admin, bundle)
	require.ErrorIs(t, err, ErrRestoreIncomplete)
	store.clearFailures()
	require.NoError(t, vaultEngine.Close(ctx))

	// Whatever the restore managed to write is readable under the restored keys, and
	// whatever it did not reach is still readable under the retained ones.
	assertRecordsReadable(t, store, kekHex, records, false)

	// Re-running the restore completes it, and the record absent from the snapshot is
	// pruned.
	resumed, resumedAdmin := openTestVault(t, store, kekHex, nil)
	require.NoError(t, resumed.RestoreBackup(ctx, resumedAdmin, bundle))
	_, err = resumed.GetSecret(ctx, resumedAdmin, "alpha", "prod", "/extra", "ADDED_AFTER_BACKUP", "")
	require.ErrorIs(t, err, model.ErrNotFound)
	require.NoError(t, resumed.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

func TestRestoreStaleDeleteFailureLeavesVaultReadable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("restore-deletes"))
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	bundle, err := vaultEngine.ExportBackup(ctx, admin)
	require.NoError(t, err)

	_, err = vaultEngine.PutSecret(ctx, admin, "beta", "prod", "ADDED_AFTER_BACKUP", model.PutSecretRequest{
		Path:          "/svc",
		Value:         "added-after-backup",
		CreateFolders: true,
	})
	require.NoError(t, err)

	store.failOnDeleteNumber(1)
	err = vaultEngine.RestoreBackup(ctx, admin, bundle)
	require.ErrorIs(t, err, ErrRestoreIncomplete)
	store.clearFailures()
	require.NoError(t, vaultEngine.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, false)

	resumed, resumedAdmin := openTestVault(t, store, kekHex, nil)
	require.NoError(t, resumed.RestoreBackup(ctx, resumedAdmin, bundle))
	require.NoError(t, resumed.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

func TestRestoreAcrossKeyGenerationsLeavesVaultReadable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("restore-generations"))
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	bundle, err := vaultEngine.ExportBackup(ctx, admin)
	require.NoError(t, err)

	// Rotate the DEKs while keeping the KEK, so the bundle's keyring and the store's
	// objects now use different data keys. A restore interrupted here leaves objects
	// from both generations behind.
	_, err = vaultEngine.Rekey(ctx, admin, model.RekeyRequest{
		NewKEK:    kekHex,
		NewKEKID:  "kek-rotated-deks",
		RewrapAll: true,
	})
	require.NoError(t, err)

	store.failOnPutNumber(3)
	err = vaultEngine.RestoreBackup(ctx, admin, bundle)
	require.ErrorIs(t, err, ErrRestoreIncomplete)
	store.clearFailures()
	require.NoError(t, vaultEngine.Close(ctx))

	// The committed keyring came from the bundle but retains the rotated keys, so both
	// generations still decrypt and the vault opens.
	assertRecordsReadable(t, store, kekHex, records, false)

	resumed, resumedAdmin := openTestVault(t, store, kekHex, nil)
	require.NoError(t, resumed.RestoreBackup(ctx, resumedAdmin, bundle))
	require.NoError(t, resumed.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

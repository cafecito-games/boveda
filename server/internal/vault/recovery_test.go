// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

	failPutKeyMutex sync.Mutex
	failPutKey      string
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

// failOnPutKeyContaining fails the write of any object whose key contains substring, so
// a specific object can be left out of a half-finished operation.
func (s *faultyStore) failOnPutKeyContaining(substring string) {
	s.failPutKeyMutex.Lock()
	defer s.failPutKeyMutex.Unlock()
	s.failPutKey = substring
}

func (s *faultyStore) putKeyFailure() string {
	s.failPutKeyMutex.Lock()
	defer s.failPutKeyMutex.Unlock()
	return s.failPutKey
}

func (s *faultyStore) clearFailures() {
	s.failPutAt = 0
	s.failDelete = 0
	s.failOnPutKeyContaining("")
}

func (s *faultyStore) Put(ctx context.Context, key string, data []byte, contentType string) error {
	if attempt := s.putCalls.Add(1); s.failPutAt > 0 && attempt == s.failPutAt {
		return fmt.Errorf("%w: put %q", errInjectedStorageFailure, key)
	}
	if substring := s.putKeyFailure(); substring != "" && strings.Contains(key, substring) {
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

func TestRepeatedlyInterruptedRekeyNeverOrphansAGeneration(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("rekey-repeated"))
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)
	require.NoError(t, vaultEngine.Close(ctx))

	// Interrupt the rewrap three times in a row, each time at the very first object
	// write so the oldest generation is never fully superseded. No run may leave the
	// store holding an object the persisted keyring cannot decrypt.
	for attempt := 1; attempt <= 3; attempt++ {
		engine, engineAdmin := openTestVault(t, store, kekHex, nil)
		store.failOnPutNumber(2)
		_, err := engine.Rekey(ctx, engineAdmin, model.RekeyRequest{
			NewKEK:    kekHex,
			NewKEKID:  fmt.Sprintf("kek-attempt-%d", attempt),
			RewrapAll: true,
		})
		require.ErrorIs(t, err, ErrRewrapIncomplete, "attempt %d", attempt)
		store.clearFailures()
		require.NoError(t, engine.Close(ctx))

		assertRecordsReadable(t, store, kekHex, records, true)
	}

	// A clean run still finishes the job and clears retention.
	resumed, resumedAdmin := openTestVault(t, store, kekHex, nil)
	_, err := resumed.Rekey(ctx, resumedAdmin, model.RekeyRequest{
		NewKEK:    kekHex,
		NewKEKID:  "kek-final",
		RewrapAll: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, resumed.keyring.RetiredGenerationCount())
	require.NoError(t, resumed.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

func TestRepeatedlyInterruptedRestoreNeverOrphansAGeneration(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("restore-repeated"))
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	bundle, err := vaultEngine.ExportBackup(ctx, admin)
	require.NoError(t, err)

	// Rotate the DEKs so the bundle's keys differ from the store's.
	_, err = vaultEngine.Rekey(ctx, admin, model.RekeyRequest{
		NewKEK:    kekHex,
		NewKEKID:  "kek-rotated",
		RewrapAll: true,
	})
	require.NoError(t, err)
	require.NoError(t, vaultEngine.Close(ctx))

	// Interrupt the restore twice at its first object write. The second run must not
	// discard the generation the first run committed as retained, because objects the
	// first run never reached are still encrypted under it.
	for attempt := 1; attempt <= 2; attempt++ {
		engine, engineAdmin := openTestVault(t, store, kekHex, nil)
		store.failOnPutNumber(2)
		err := engine.RestoreBackup(ctx, engineAdmin, bundle)
		require.ErrorIs(t, err, ErrRestoreIncomplete, "attempt %d", attempt)
		store.clearFailures()
		require.NoError(t, engine.Close(ctx))

		assertRecordsReadable(t, store, kekHex, records, false)
	}

	resumed, resumedAdmin := openTestVault(t, store, kekHex, nil)
	require.NoError(t, resumed.RestoreBackup(ctx, resumedAdmin, bundle))
	require.NoError(t, resumed.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

func TestRestoreOfBundleWithoutAProjectLeavesItsObjectsReadable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("restore-missing-project"))
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	bundle, err := vaultEngine.ExportBackup(ctx, admin)
	require.NoError(t, err)

	// A project created after the backup has no DEK in the bundle's keyring at all, so
	// reading its objects depends on the retained generation rather than an active key.
	_, err = vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "gamma",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)
	_, err = vaultEngine.PutSecret(ctx, admin, "gamma", "prod", "LATE_SECRET", model.PutSecretRequest{
		Path:          "/",
		Value:         "created-after-backup",
		CreateFolders: true,
	})
	require.NoError(t, err)

	// Interrupt before the stale-object sweep, so gamma's objects survive the restore
	// while the restored keyring holds no active DEK for gamma.
	store.failOnDeleteNumber(1)
	err = vaultEngine.RestoreBackup(ctx, admin, bundle)
	require.ErrorIs(t, err, ErrRestoreIncomplete)
	store.clearFailures()
	require.NoError(t, vaultEngine.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)

	resumed, resumedAdmin := openTestVault(t, store, kekHex, nil)
	require.NoError(t, resumed.RestoreBackup(ctx, resumedAdmin, bundle))
	require.NoError(t, resumed.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

func TestRestoreKeepsSealedAuditArchivesReadable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	kekHex := testKEKHex(t)

	// A bundle exported from one vault carries that vault's audit key. Audit archives
	// are not part of a backup, so the ones in the destination's store belong to the
	// destination and must stay readable after its keyring is replaced.
	sourceStore := storage.NewMemoryStore("audit-restore-source")
	sourceVault, sourceAdmin := openTestVault(t, sourceStore, kekHex, nil)
	seedRecords(t, sourceVault, sourceAdmin)
	bundle, err := sourceVault.ExportBackup(ctx, sourceAdmin)
	require.NoError(t, err)
	require.NoError(t, sourceVault.Close(ctx))

	destinationStore := storage.NewMemoryStore("audit-restore-destination")
	destinationVault, destinationAdmin := openTestVault(t, destinationStore, kekHex, nil)
	seedRecords(t, destinationVault, destinationAdmin)

	const archiveKey = "audit/2026/05/10/20260510T120000Z-0123456789ab.jsonl.zst.enc"
	archivePlaintext := []byte(`{"id":"evt-before-restore","action":"secret.read"}`)
	sealed, err := destinationVault.keyring.SealArchive(archiveKey, archivePlaintext)
	require.NoError(t, err)

	require.NoError(t, destinationVault.RestoreBackup(ctx, destinationAdmin, bundle))

	// The running vault keeps sealing and opening under the same audit key.
	opened, err := destinationVault.keyring.OpenArchive(archiveKey, sealed)
	require.NoError(t, err, "restore must not orphan the live audit key")
	assert.Equal(t, archivePlaintext, opened)
	require.NoError(t, destinationVault.Close(ctx))

	// The keyring the restore persisted holds that same key, so archives survive the
	// restart too.
	reopened, _ := openTestVault(t, destinationStore, kekHex, nil)
	opened, err = reopened.keyring.OpenArchive(archiveKey, sealed)
	require.NoError(t, err, "the persisted keyring must hold the live audit key")
	assert.Equal(t, archivePlaintext, opened)
	require.NoError(t, reopened.Close(ctx))
}

func TestRekeyAfterAnInterruptedRunStillRotatesTheDEKs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("rekey-resume-rotates"))
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	const aad = "vault/projects/alpha/meta.enc"
	sealedUnderFirstGeneration, err := vaultEngine.keyring.SealProjectObject("alpha", aad, []byte("first-generation"))
	require.NoError(t, err)

	// Interrupt a rewrap so the next run starts with a pending one.
	store.failOnPutNumber(2)
	_, err = vaultEngine.Rekey(ctx, admin, model.RekeyRequest{
		NewKEK: kekHex, NewKEKID: "kek-interrupted", RewrapAll: true,
	})
	require.ErrorIs(t, err, ErrRewrapIncomplete)
	store.clearFailures()
	require.NoError(t, vaultEngine.Close(ctx))

	resumed, resumedAdmin := openTestVault(t, store, kekHex, nil)
	sealedUnderSecondGeneration, err := resumed.keyring.SealProjectObject("alpha", aad, []byte("second-generation"))
	require.NoError(t, err)

	// Finishing the pending rewrap must not stand in for the rotation this call asked
	// for: reporting success without rotating would leave the operator believing the
	// DEKs had been replaced when they had not.
	response, err := resumed.Rekey(ctx, resumedAdmin, model.RekeyRequest{
		NewKEK: kekHex, NewKEKID: "kek-resumed", RewrapAll: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "kek-resumed", response.ActiveKEKID)
	assert.Positive(t, response.RewrappedCount)
	assert.Equal(t, 0, resumed.keyring.RetiredGenerationCount(), "retention must be settled")

	// Both earlier generations are genuinely superseded, so neither key opens an
	// object any more.
	_, err = resumed.keyring.OpenProjectObject("alpha", aad, sealedUnderFirstGeneration)
	require.Error(t, err, "the first generation's DEK is still live")
	_, err = resumed.keyring.OpenProjectObject("alpha", aad, sealedUnderSecondGeneration)
	require.Error(t, err, "the rotation this call requested did not happen")

	require.NoError(t, resumed.Close(ctx))
	assertRecordsReadable(t, store, kekHex, records, true)
}

func TestRestoreOfABundleCapturedMidRewrapKeepsItsOwnGenerations(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("restore-mixed-bundle"))
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	// A backup taken while a rewrap is pending legitimately contains objects under two
	// generations, and a keyring that retains both.
	store.failOnPutNumber(2)
	_, err := vaultEngine.Rekey(ctx, admin, model.RekeyRequest{
		NewKEK: kekHex, NewKEKID: "kek-interrupted", RewrapAll: true,
	})
	require.ErrorIs(t, err, ErrRewrapIncomplete)
	store.clearFailures()
	require.Positive(t, vaultEngine.keyring.RetiredGenerationCount())

	bundle, err := vaultEngine.ExportBackup(ctx, admin)
	require.NoError(t, err)

	// Restoring it must not discard the generations the bundle itself depends on: the
	// objects it writes back include ones encrypted under them.
	require.NoError(t, vaultEngine.RestoreBackup(ctx, admin, bundle))
	require.NoError(t, vaultEngine.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)

	// A later rewrap settles the bundle's generations as usual.
	resumed, resumedAdmin := openTestVault(t, store, kekHex, nil)
	_, err = resumed.Rekey(ctx, resumedAdmin, model.RekeyRequest{
		NewKEK: kekHex, NewKEKID: "kek-settled", RewrapAll: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, resumed.keyring.RetiredGenerationCount())
	require.NoError(t, resumed.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

func TestRekeyRewrapsSecretsWhoseProjectMetadataIsMissing(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newFaultyStore(storage.NewMemoryStore("rewrap-orphan-secret"))
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	_, err := vaultEngine.CreateProject(ctx, admin, model.CreateProjectRequest{
		Slug:         "gamma",
		Environments: []string{"prod"},
	})
	require.NoError(t, err)
	_, err = vaultEngine.PutSecret(ctx, admin, "gamma", "prod", "ORPHAN_SECRET", model.PutSecretRequest{
		Path:          "/",
		Value:         "orphan-value",
		CreateFolders: true,
	})
	require.NoError(t, err)
	orphan := seededRecord{project: "gamma", environment: "prod", name: "ORPHAN_SECRET", value: "orphan-value"}

	bundle, err := vaultEngine.ExportBackup(ctx, admin)
	require.NoError(t, err)
	require.NoError(t, vaultEngine.DeleteProject(ctx, admin, "gamma"))

	// Restore writes a project's secret objects before its metadata object, so a
	// failure in between leaves secrets in the store with no project record. They are
	// still readable, so a later rewrap must cover them.
	store.failOnPutKeyContaining("projects/gamma/meta.enc")
	err = vaultEngine.RestoreBackup(ctx, admin, bundle)
	require.ErrorIs(t, err, ErrRestoreIncomplete)
	store.clearFailures()
	require.NoError(t, vaultEngine.Close(ctx))

	reopened, reopenedAdmin := openTestVault(t, store, kekHex, nil)
	require.Contains(t, reopened.secrets, "gamma", "the orphan secret must still be hydrated")
	require.NotContains(t, reopened.projects, "gamma", "the project record is the object that failed to write")

	// A rewrap that skipped the orphan would then drop the only key that opens it.
	_, err = reopened.Rekey(ctx, reopenedAdmin, model.RekeyRequest{
		NewKEK: kekHex, NewKEKID: "kek-rotated", RewrapAll: true,
	})
	require.NoError(t, err)
	require.NoError(t, reopened.Close(ctx))

	assertRecordsReadable(t, store, kekHex, append(records, orphan), false)
}

func TestRekeyRefusesToRetireKeysWhileAnObjectItDoesNotKnowRemains(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := storage.NewMemoryStore("rewrap-unknown-object")
	kekHex := testKEKHex(t)

	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	records := seedRecords(t, vaultEngine, admin)

	// An object kind the rewrap does not cover must block retirement of the keys it
	// might depend on, rather than being silently left behind under a dropped key.
	sealed, err := vaultEngine.keyring.SealVaultObject("unknown:v1", []byte("payload"))
	require.NoError(t, err)
	require.NoError(t, store.Put(ctx, "vault/future/thing.enc", sealed, "application/json"))

	_, err = vaultEngine.Rekey(ctx, admin, model.RekeyRequest{
		NewKEK: kekHex, NewKEKID: "kek-rotated", RewrapAll: true,
	})
	require.ErrorIs(t, err, ErrRewrapIncomplete)
	assert.Positive(t, vaultEngine.keyring.RetiredGenerationCount(),
		"the superseded keys must be kept while an unverified object remains")
	require.NoError(t, vaultEngine.Close(ctx))

	// The vault still opens, and the operation is re-runnable once the object is gone.
	assertRecordsReadable(t, store, kekHex, records, true)

	resumed, resumedAdmin := openTestVault(t, store, kekHex, nil)
	require.NoError(t, store.Delete(ctx, "vault/future/thing.enc"))
	_, err = resumed.Rekey(ctx, resumedAdmin, model.RekeyRequest{
		NewKEK: kekHex, NewKEKID: "kek-settled", RewrapAll: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, resumed.keyring.RetiredGenerationCount())
	require.NoError(t, resumed.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

func TestRekeyRewrapsARevocationsObjectThatHydratesEmpty(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := storage.NewMemoryStore("rewrap-empty-revocations")
	kekHex := testKEKHex(t)
	issuedAt := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	clockNow := issuedAt
	vaultEngine, admin := openTestVault(t, store, kekHex, nil)
	vaultEngine.now = func() time.Time { return clockNow }
	records := seedRecords(t, vaultEngine, admin)

	// Revoke a token so the revocations object exists, then let it expire. Hydration
	// drops expired entries, so the object stays in the store while the in-memory map
	// is empty.
	require.NoError(t, vaultEngine.persistRevocationsLocked(ctx, map[string]int64{
		"expired-token-id": issuedAt.Add(time.Minute).Unix(),
	}))
	require.NoError(t, vaultEngine.Close(ctx))

	reopened, reopenedAdmin := openTestVault(t, store, kekHex, nil)
	reopened.now = func() time.Time { return issuedAt.Add(24 * time.Hour) }
	require.Empty(t, reopened.revocations, "the expired entry must have been dropped")

	_, err := store.Get(ctx, model.RevocationsObjectKey)
	require.NoError(t, err, "the object itself must still be in the store")

	// Skipping it would leave it under the superseded key, so the rewrap could never
	// complete and the operation would never become resumable.
	_, err = reopened.Rekey(ctx, reopenedAdmin, model.RekeyRequest{
		NewKEK: kekHex, NewKEKID: "kek-rotated", RewrapAll: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, reopened.keyring.RetiredGenerationCount())
	require.NoError(t, reopened.Close(ctx))

	assertRecordsReadable(t, store, kekHex, records, true)
}

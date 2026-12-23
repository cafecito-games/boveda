// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"
	"github.com/klauspost/compress/zstd"

	"github.com/cafecito-games/boveda/server/internal/auth"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/storage"
)

// ErrRewrapIncomplete reports that a rekey persisted its new key material but could not
// finish re-encrypting every object. The vault stays fully readable, because the
// persisted keyring retains the superseded keys; re-running the rekey with rewrap_all
// resumes the work.
var ErrRewrapIncomplete = errors.New("rekey committed new key material but did not re-encrypt every object; re-run rekey with rewrap_all")

// ErrRestoreIncomplete reports that a restore committed its key material but could not
// finish writing or pruning objects. The vault stays readable, because the persisted
// keyring retains the keys of the generation being replaced, but the store may still
// hold records the snapshot does not contain until the restore is re-run.
var ErrRestoreIncomplete = errors.New("restore committed new key material but did not finish writing every object; re-run restore with the same bundle")

const (
	backupFormatVersion = 1
	backupAAD           = "backup:v1"

	// maxBackupDecompressedBytes bounds how much a restore will decompress. A bundle
	// that expands past this is refused instead of being buffered, so a small hostile
	// input cannot exhaust memory.
	maxBackupDecompressedBytes = 512 << 20 // 512 MiB
)

type backupSnapshot struct {
	FormatVersion int               `json:"format_version"`
	CreatedAt     time.Time         `json:"created_at"`
	ActiveKEKID   string            `json:"active_kek_id"`
	Objects       map[string][]byte `json:"objects"`
}

// Rekey rotates the vault Master Key (KEK) and optionally rotates and re-encrypts all DEK-protected objects (admin only).
func (v *Vault) Rekey(ctx context.Context, caller *Caller, request model.RekeyRequest) (model.RekeyResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.RekeyResponse{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "admin.rekey", "*", "*", "/"); err != nil {
		return model.RekeyResponse{}, err
	}

	started := time.Now()
	ctx, span := v.telemetry.StartSpan(ctx, "vault.rekey", "vault", observe.Attributes{
		"rewrap_all": request.RewrapAll,
	})
	rekeyStatus := observe.SpanStatusInternalError
	defer func() {
		_ = span.End(rekeyStatus)
	}()

	newKEK, err := config.DecodeMasterKey(request.NewKEK)
	if err != nil {
		rekeyStatus = observe.SpanStatusInvalidArgument
		return model.RekeyResponse{}, fmt.Errorf("%w: invalid new_kek: %v", model.ErrInvalidInput, err)
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	previousKEKID := v.keyring.ActiveKEKID()
	keyringState := v.keyring.State()

	if _, err := v.keyring.Rekey(newKEK, request.NewKEKID); err != nil {
		return model.RekeyResponse{}, fmt.Errorf("rekey keyring: %w", err)
	}
	// A rewrap left pending by an interrupted run is finished first, under the keys
	// that run already committed. Rotating on top of it would make a third generation
	// live while the store still holds objects under the first, and no key generation
	// the store still needs may be discarded.
	//
	// Finishing the pending work is not a substitute for what this call asked for:
	// the requested rotation still runs afterwards, so a caller that asks to rotate
	// always gets a rotation rather than a silent no-op reported as success.
	if request.RewrapAll && v.keyring.RetiredGenerationCount() > 0 {
		if err := v.persistKeyringLocked(ctx); err != nil {
			v.keyring.RestoreState(keyringState)
			return model.RekeyResponse{}, err
		}
		v.activeKEK = bytes.Clone(newKEK)

		if err := v.completePendingRewrapLocked(ctx); err != nil {
			return model.RekeyResponse{}, err
		}
		// The pending rewrap is settled, so this call starts from a clean keyring and
		// a rollback to the state before it would undo work already committed.
		keyringState = v.keyring.State()
	}

	if request.RewrapAll {
		// Rotation retains the superseded DEKs, so the keyring persisted below can read
		// both the old and the new generation.
		if err := v.keyring.RotateProjectAndVaultDEKs(); err != nil {
			v.keyring.RestoreState(keyringState)
			return model.RekeyResponse{}, fmt.Errorf("rotate DEKs: %w", err)
		}
	}

	// Persist the keyring before rewriting any object. This single write is the commit
	// point: once it lands, every object is readable under either the active or a
	// retained key, so an interrupted rewrap below leaves a mixed but fully readable
	// store rather than objects the persisted keyring cannot decrypt.
	if err := v.persistKeyringLocked(ctx); err != nil {
		v.keyring.RestoreState(keyringState)
		return model.RekeyResponse{}, err
	}
	v.activeKEK = bytes.Clone(newKEK)

	rewrappedCount := 0
	if request.RewrapAll {
		if err := v.completePendingRewrapLocked(ctx); err != nil {
			return model.RekeyResponse{}, err
		}
		rewrappedCount = v.countRewrappableObjectsLocked()
	}

	activeKEKID := v.keyring.ActiveKEKID()
	completedAt := v.currentTime().UTC()

	rekeyStatus = observe.SpanStatusOK
	_ = span.SetAttribute("rewrapped_count", int64(rewrappedCount))
	v.telemetry.RecordDuration(ctx, "boveda.vault.rekey.duration_ms", time.Since(started), observe.Attributes{
		"rewrap_all": request.RewrapAll,
	})
	if rewrappedCount > 0 {
		v.telemetry.RecordCounter(ctx, "boveda.vault.rekey.objects_rewrapped", int64(rewrappedCount), nil)
	}

	v.recordCallerAudit(ctx, caller, "admin.rekey", "", "", "/", "", "allowed", "", fmt.Sprintf("previous_kek_id=%s active_kek_id=%s rewrap_all=%t rewrapped_count=%d", previousKEKID, activeKEKID, request.RewrapAll, rewrappedCount))
	return model.RekeyResponse{
		PreviousKEKID:   previousKEKID,
		ActiveKEKID:     activeKEKID,
		RewrappedCount:  rewrappedCount,
		CompletedAtTime: completedAt.Format(time.RFC3339),
	}, nil
}

// rewrapAllObjectsLocked re-encrypts every DEK-protected object under the keyring's
// active keys. It is safe to re-run: each write is idempotent, and objects not yet
// rewritten stay readable through the keyring's retained generations.
// completePendingRewrapLocked re-encrypts every object under the active keys and then
// retires the superseded generations. Dropping them is deferred until the rewrap has
// finished, because until then they are the only keys that open part of the store.
//
// A failure to persist the drop is not fatal: the retained keys stay valid and correct,
// and the next rewrap settles them.
func (v *Vault) completePendingRewrapLocked(ctx context.Context) error {
	if err := v.rewrapAllObjectsLocked(ctx); err != nil {
		return err
	}
	// The rewrap walks hydrated state, while the keys that may be dropped are the ones
	// the store depends on. Those two sets have come apart before, so the store itself
	// is checked: a key generation is retired only once every object is provably
	// readable without it.
	if err := v.verifyActiveGenerationLocked(ctx); err != nil {
		return err
	}
	if v.keyring.DropRetiredDEKs() {
		if err := v.persistKeyringLocked(ctx); err != nil {
			v.logKeyringRetentionWarning(ctx, err)
		}
	}
	return nil
}

// verifyActiveGenerationLocked reads every vault object and decrypts it under the
// active keys alone. An object that still needs a superseded key, or whose key names an
// object kind this check does not recognize, fails the rewrap with the retained keys
// left in place, so the vault stays openable and the operation can be re-run.
func (v *Vault) verifyActiveGenerationLocked(ctx context.Context) error {
	objectInfos, err := v.store.List(ctx, "vault/")
	if err != nil {
		return fmt.Errorf("%w: list vault objects to verify rewrap: %v", ErrRewrapIncomplete, err)
	}

	for _, info := range objectInfos {
		// The keyring is wrapped by the KEK rather than a DEK, so it has no generation.
		if info.Key == model.KeyringObjectKey {
			continue
		}
		blob, getErr := v.store.Get(ctx, info.Key)
		if getErr != nil {
			return fmt.Errorf("%w: read %q to verify rewrap: %v", ErrRewrapIncomplete, info.Key, getErr)
		}
		if openErr := v.openWithActiveKeysLocked(info.Key, blob); openErr != nil {
			return fmt.Errorf("%w: %q still requires a superseded key: %v", ErrRewrapIncomplete, info.Key, openErr)
		}
	}
	return nil
}

// openWithActiveKeysLocked decrypts one vault object under the active keys, dispatching
// on its object key exactly as hydration does. An unrecognized key is an error rather
// than a skip: a new object kind must be rewrapped before its generation is retired.
func (v *Vault) openWithActiveKeysLocked(objectKey string, blob []byte) error {
	switch {
	case objectKey == model.RevocationsObjectKey:
		_, err := v.keyring.OpenVaultObjectWithActiveKey(revocationsAAD, blob)
		return err

	case strings.HasPrefix(objectKey, "vault/identities/") && strings.HasSuffix(objectKey, ".enc"):
		identityID := strings.TrimSuffix(strings.TrimPrefix(objectKey, "vault/identities/"), ".enc")
		_, err := v.keyring.OpenVaultObjectWithActiveKey(identityObjectAAD(identityID), blob)
		return err

	case strings.HasPrefix(objectKey, "vault/projects/") && strings.HasSuffix(objectKey, "/meta.enc"):
		projectSlug := strings.TrimSuffix(strings.TrimPrefix(objectKey, "vault/projects/"), "/meta.enc")
		_, err := v.keyring.OpenProjectObjectWithActiveKey(projectSlug, projectMetaAAD(projectSlug), blob)
		return err

	case isSecretObjectKey(objectKey):
		projectSlug, _, ok := parseSecretObjectKey(objectKey)
		if !ok {
			return fmt.Errorf("secret object key %q is malformed", objectKey)
		}
		_, err := v.keyring.OpenProjectObjectWithActiveKey(projectSlug, secretObjectAAD(objectKey), blob)
		return err

	default:
		return fmt.Errorf("unrecognized vault object kind")
	}
}

func (v *Vault) rewrapAllObjectsLocked(ctx context.Context) error {
	// Secrets are traversed by their own project keys rather than through v.projects.
	// An interrupted restore can leave a project's secrets in the store without its
	// metadata object, because the two are written separately; those secrets are still
	// hydrated and read, so a rewrap that skipped them would drop the only key that
	// opens them.
	projectSlugs := make(map[string]struct{}, len(v.projects)+len(v.secrets))
	for projectSlug := range v.projects {
		projectSlugs[projectSlug] = struct{}{}
	}
	for projectSlug := range v.secrets {
		projectSlugs[projectSlug] = struct{}{}
	}

	for _, projectSlug := range slices.Sorted(maps.Keys(projectSlugs)) {
		if project, recorded := v.projects[projectSlug]; recorded {
			if err := v.persistProjectLocked(ctx, project); err != nil {
				return fmt.Errorf("%w: rewrap project %q: %v", ErrRewrapIncomplete, projectSlug, err)
			}
		}

		for _, environmentSlug := range slices.Sorted(maps.Keys(v.secrets[projectSlug])) {
			secretMap := v.secrets[projectSlug][environmentSlug]
			for _, secretKey := range slices.Sorted(maps.Keys(secretMap)) {
				if err := v.persistSecretLocked(ctx, secretMap[secretKey]); err != nil {
					return fmt.Errorf("%w: rewrap secret %q: %v", ErrRewrapIncomplete, secretKey, err)
				}
			}
		}
	}

	for _, identityID := range slices.Sorted(maps.Keys(v.identities)) {
		if err := v.persistIdentityLocked(ctx, v.identities[identityID]); err != nil {
			return fmt.Errorf("%w: rewrap identity %q: %v", ErrRewrapIncomplete, identityID, err)
		}
	}

	// The revocations object is rewritten whenever it exists, not only when it holds
	// entries. Hydration drops expired tokens, so the in-memory map can be empty while
	// the object is still in the store under a superseded key: skipping it would leave
	// that key needed forever and make the rewrap unresumable.
	revocationsStored, err := v.objectExistsLocked(ctx, model.RevocationsObjectKey)
	if err != nil {
		return fmt.Errorf("%w: rewrap revocations: %v", ErrRewrapIncomplete, err)
	}
	if len(v.revocations) > 0 || revocationsStored {
		if err := v.persistRevocationsLocked(ctx, v.revocations); err != nil {
			return fmt.Errorf("%w: rewrap revocations: %v", ErrRewrapIncomplete, err)
		}
	}
	return nil
}

func (v *Vault) objectExistsLocked(ctx context.Context, objectKey string) (bool, error) {
	if _, err := v.store.Get(ctx, objectKey); err != nil {
		if errors.Is(err, storage.ErrObjectNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("read %q: %w", objectKey, err)
	}
	return true, nil
}

func (v *Vault) countRewrappableObjectsLocked() int {
	count := len(v.projects) + len(v.identities)
	for _, environmentMap := range v.secrets {
		for _, secretMap := range environmentMap {
			count += len(secretMap)
		}
	}
	if len(v.revocations) > 0 {
		count++
	}
	return count
}

func (v *Vault) logKeyringRetentionWarning(ctx context.Context, err error) {
	if v.logger == nil {
		return
	}
	v.logger.WarnContext(ctx, "retained DEK generations could not be dropped",
		slog.String("error", err.Error()),
	)
}

// ExportBackup creates an encrypted, zstd-compressed portable snapshot of all vault objects (admin only).
func (v *Vault) ExportBackup(ctx context.Context, caller *Caller) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := v.authorizeAdmin(ctx, caller, "admin.backup", "*", "*", "/"); err != nil {
		return nil, err
	}

	started := time.Now()
	ctx, span := v.telemetry.StartSpan(ctx, "vault.backup_export", "vault", nil)
	exportStatus := observe.SpanStatusInternalError
	defer func() {
		_ = span.End(exportStatus)
	}()

	v.mu.RLock()
	activeKEK := bytes.Clone(v.activeKEK)
	activeKEKID := v.keyring.ActiveKEKID()

	objectInfos, err := v.store.List(ctx, "vault/")
	if err != nil {
		v.mu.RUnlock()
		return nil, fmt.Errorf("list vault objects for backup: %w", err)
	}

	objects := make(map[string][]byte, len(objectInfos))
	for _, info := range objectInfos {
		blob, getErr := v.store.Get(ctx, info.Key)
		if getErr != nil {
			v.mu.RUnlock()
			return nil, fmt.Errorf("read vault object %q for backup: %w", info.Key, getErr)
		}
		objects[info.Key] = blob
	}
	v.mu.RUnlock()

	snapshot := backupSnapshot{
		FormatVersion: backupFormatVersion,
		CreatedAt:     v.currentTime().UTC(),
		ActiveKEKID:   activeKEKID,
		Objects:       objects,
	}

	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return nil, fmt.Errorf("marshal backup snapshot: %w", err)
	}

	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("create backup zstd encoder: %w", err)
	}
	compressed := encoder.EncodeAll(encoded, make([]byte, 0, len(encoded)/2))
	_ = encoder.Close()

	sealed, err := crypto.Seal(activeKEK, activeKEKID, []byte(backupAAD), compressed)
	if err != nil {
		return nil, fmt.Errorf("encrypt backup snapshot: %w", err)
	}

	exportStatus = observe.SpanStatusOK
	_ = span.SetAttribute("object_count", int64(len(objects)))
	_ = span.SetAttribute("backup_bytes", int64(len(sealed)))
	v.telemetry.RecordDuration(ctx, "boveda.vault.backup.duration_ms", time.Since(started), observe.Attributes{
		"operation": "export",
	})
	v.telemetry.RecordDistribution(ctx, "boveda.vault.backup.bytes", float64(len(sealed)), observe.UnitByte, observe.Attributes{
		"operation": "export",
	})
	v.recordCallerAudit(ctx, caller, "admin.backup", "", "", "/", "", "allowed", "", fmt.Sprintf("object_count=%d", len(objects)))
	return sealed, nil
}

// RestoreBackup validates, decrypts, persists, and re-hydrates a previously exported backup bundle (admin only).
func (v *Vault) RestoreBackup(ctx context.Context, caller *Caller, bundle []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := v.authorizeAdmin(ctx, caller, "admin.restore", "*", "*", "/"); err != nil {
		return err
	}
	if len(bundle) == 0 {
		return fmt.Errorf("%w: backup bundle is empty", model.ErrInvalidInput)
	}

	started := time.Now()
	ctx, span := v.telemetry.StartSpan(ctx, "vault.backup_restore", "vault", observe.Attributes{
		"backup_bytes": int64(len(bundle)),
	})
	restoreStatus := observe.SpanStatusInternalError
	defer func() {
		_ = span.End(restoreStatus)
	}()

	v.mu.Lock()
	defer v.mu.Unlock()

	compressed, _, err := crypto.Open(v.activeKEK, []byte(backupAAD), bundle)
	if err != nil {
		return fmt.Errorf("%w: decrypt backup bundle: %v", model.ErrInvalidInput, err)
	}

	decoder, err := zstd.NewReader(
		nil,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(maxBackupDecompressedBytes),
	)
	if err != nil {
		return fmt.Errorf("create backup zstd decoder: %w", err)
	}
	plainJSON, err := decoder.DecodeAll(compressed, nil)
	decoder.Close()
	if err != nil {
		return fmt.Errorf("%w: decompress backup bundle: %v", model.ErrInvalidInput, err)
	}

	var snapshot backupSnapshot
	if err := json.Unmarshal(plainJSON, &snapshot); err != nil {
		return fmt.Errorf("%w: decode backup snapshot: %v", model.ErrInvalidInput, err)
	}
	if snapshot.FormatVersion != backupFormatVersion {
		return fmt.Errorf("%w: unsupported backup format version %d", model.ErrInvalidInput, snapshot.FormatVersion)
	}
	keyringBlob, hasKeyring := snapshot.Objects[model.KeyringObjectKey]
	if !hasKeyring {
		return fmt.Errorf("%w: backup snapshot missing keyring", model.ErrInvalidInput)
	}
	for objectKey := range snapshot.Objects {
		if !strings.HasPrefix(objectKey, "vault/") {
			return fmt.Errorf("%w: backup snapshot contains disallowed key %q", model.ErrInvalidInput, objectKey)
		}
	}

	restoredKeyring, err := crypto.UnmarshalKeyring(v.activeKEK, keyringBlob)
	if err != nil {
		return fmt.Errorf("%w: unmarshal backup keyring: %v", model.ErrInvalidInput, err)
	}

	projects, secrets, identities, revocations, err := hydrateFromSnapshotObjects(restoredKeyring, snapshot.Objects, v.currentTime().UTC().Unix())
	if err != nil {
		return fmt.Errorf("%w: validate backup objects: %v", model.ErrInvalidInput, err)
	}

	existingObjects, err := v.store.List(ctx, "vault/")
	if err != nil {
		return fmt.Errorf("list existing vault objects before restore: %w", err)
	}

	// A bundle exported while a rewrap was pending legitimately contains objects under
	// more than one generation, and a keyring that retains all of them. Those are the
	// bundle's own keys, not keys borrowed for this restore, so they must survive it.
	snapshotRetention := restoredKeyring.RetentionState()

	// Carry the live generation's DEKs into the restored keyring as retained keys, so
	// the keyring persisted below can read both the objects already in the store and
	// the ones this restore writes. This runs before the commit point, so a keyring
	// that cannot hold another generation fails the restore without touching the store.
	if err := restoredKeyring.RetainDEKsFrom(v.keyring); err != nil {
		return fmt.Errorf("%w: %v", model.ErrInvalidInput, err)
	}

	// Audit archives live outside the backup prefix, so they belong to the live vault
	// and stay sealed under its audit key. The restored keyring takes that key over;
	// otherwise every sealed archive in the store becomes unauthenticatable.
	restoredKeyring.AdoptAuditDEKFrom(v.keyring)

	// Persist the restored keyring first. This single write is the commit point: before
	// it, nothing in the store has changed; after it, every object is readable under
	// either the restored keys or a retained one, so an interrupted restore leaves a
	// mixed but fully readable store rather than one that cannot be opened at all.
	keyringState := v.keyring.State()
	previousKeyring := v.keyring
	v.keyring = restoredKeyring
	if err := v.persistKeyringLocked(ctx); err != nil {
		v.keyring = previousKeyring
		v.keyring.RestoreState(keyringState)
		return fmt.Errorf("persist restored keyring: %w", err)
	}

	for _, objectKey := range slices.Sorted(maps.Keys(snapshot.Objects)) {
		if objectKey == model.KeyringObjectKey {
			continue
		}
		if err := v.store.Put(ctx, objectKey, snapshot.Objects[objectKey], jsonContentType); err != nil {
			return fmt.Errorf("%w: write vault object %q: %v", ErrRestoreIncomplete, objectKey, err)
		}
	}

	for _, existing := range existingObjects {
		if _, keep := snapshot.Objects[existing.Key]; keep {
			continue
		}
		if err := v.store.Delete(ctx, existing.Key); err != nil {
			return fmt.Errorf("%w: delete stale vault object %q: %v", ErrRestoreIncomplete, existing.Key, err)
		}
	}

	// The store now matches the snapshot exactly, so the keys borrowed from the
	// previous generation are no longer needed. Only those are given back: dropping
	// every generation would take the bundle's own retained keys with them and leave
	// the objects this restore just wrote under them unreadable.
	if restoredKeyring.SetRetentionState(snapshotRetention) {
		if err := v.persistKeyringLocked(ctx); err != nil {
			v.logKeyringRetentionWarning(ctx, err)
		}
	}

	privateKey, publicKey, _ := restoredKeyring.SigningKeys()
	v.tokenSigner = auth.NewTokenSigner(privateKey, publicKey)
	v.projects = projects
	v.secrets = secrets
	v.identities = identities
	v.revocations = revocations
	clear(v.plans)

	restoreStatus = observe.SpanStatusOK
	_ = span.SetAttribute("object_count", int64(len(snapshot.Objects)))
	v.telemetry.RecordDuration(ctx, "boveda.vault.backup.duration_ms", time.Since(started), observe.Attributes{
		"operation": "restore",
	})
	v.telemetry.RecordDistribution(ctx, "boveda.vault.backup.bytes", float64(len(bundle)), observe.UnitByte, observe.Attributes{
		"operation": "restore",
	})
	v.recordCallerAudit(ctx, caller, "admin.restore", "", "", "/", "", "allowed", "", fmt.Sprintf("object_count=%d", len(snapshot.Objects)))
	return nil
}

func hydrateFromSnapshotObjects(
	keyring *crypto.Keyring,
	objects map[string][]byte,
	nowUnix int64,
) (
	map[string]*model.Project,
	map[string]map[string]map[string]*model.SecretRecord,
	map[string]*model.Identity,
	map[string]int64,
	error,
) {
	projects := make(map[string]*model.Project)
	secrets := make(map[string]map[string]map[string]*model.SecretRecord)
	identities := make(map[string]*model.Identity)
	revocations := make(map[string]int64)
	var secretKeys []string

	for _, key := range slices.Sorted(maps.Keys(objects)) {
		blob := objects[key]
		switch {
		case key == model.KeyringObjectKey:
			continue

		case key == model.RevocationsObjectKey:
			plaintext, err := keyring.OpenVaultObject(revocationsAAD, blob)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("decrypt revocations: %w", err)
			}
			var payload revocationStoreData
			if err := json.Unmarshal(plaintext, &payload); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("decode revocations: %w", err)
			}
			for tokenID, expiresAt := range payload.Tokens {
				if expiresAt >= nowUnix-revocationPruneSkewSecs {
					revocations[tokenID] = expiresAt
				}
			}

		case strings.HasPrefix(key, "vault/identities/") && strings.HasSuffix(key, ".enc"):
			identityID := strings.TrimSuffix(strings.TrimPrefix(key, "vault/identities/"), ".enc")
			plaintext, err := keyring.OpenVaultObject(identityObjectAAD(identityID), blob)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("decrypt identity %q: %w", identityID, err)
			}
			var identity model.Identity
			if err := json.Unmarshal(plaintext, &identity); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("decode identity %q: %w", identityID, err)
			}
			if identity.ID != identityID {
				return nil, nil, nil, nil, fmt.Errorf("identity %q ID mismatch", identityID)
			}
			if identity.Policies == nil {
				identity.Policies = []model.PolicyRule{}
			}
			if identity.AgentAccess != "" {
				if err := validateRestrictedIdentityCandidate(&identity); err != nil {
					return nil, nil, nil, nil, fmt.Errorf("identity %q has invalid persisted restriction: %w", identityID, err)
				}
			}
			identities[identity.ID] = &identity

		case strings.HasPrefix(key, "vault/projects/") && strings.HasSuffix(key, "/meta.enc"):
			projectSlug := strings.TrimSuffix(strings.TrimPrefix(key, "vault/projects/"), "/meta.enc")
			plaintext, err := keyring.OpenProjectObject(projectSlug, projectMetaAAD(projectSlug), blob)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("decrypt project %q: %w", projectSlug, err)
			}
			var project model.Project
			if err := json.Unmarshal(plaintext, &project); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("decode project %q: %w", projectSlug, err)
			}
			if project.Slug != projectSlug {
				return nil, nil, nil, nil, fmt.Errorf("project %q slug mismatch", projectSlug)
			}
			normalizeProjectStructure(&project)
			projects[project.Slug] = &project
			secrets[project.Slug] = make(map[string]map[string]*model.SecretRecord)
			for environmentSlug := range project.Environments {
				secrets[project.Slug][environmentSlug] = make(map[string]*model.SecretRecord)
			}

		case isSecretObjectKey(key):
			secretKeys = append(secretKeys, key)
		}
	}

	for _, key := range secretKeys {
		projectSlug, environmentSlug, ok := parseSecretObjectKey(key)
		if !ok {
			continue
		}
		plaintext, err := keyring.OpenProjectObject(projectSlug, secretObjectAAD(key), objects[key])
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("decrypt secret %q: %w", key, err)
		}
		var record model.SecretRecord
		if err := json.Unmarshal(plaintext, &record); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("decode secret %q: %w", key, err)
		}
		if record.Project != projectSlug || record.Environment != environmentSlug || model.SecretObjectKey(record.Project, record.Environment, record.Path, record.Name) != key {
			return nil, nil, nil, nil, fmt.Errorf("secret %q coordinate mismatch", key)
		}
		if secrets[projectSlug] == nil {
			secrets[projectSlug] = make(map[string]map[string]*model.SecretRecord)
		}
		if secrets[projectSlug][environmentSlug] == nil {
			secrets[projectSlug][environmentSlug] = make(map[string]*model.SecretRecord)
		}
		secrets[projectSlug][environmentSlug][secretMapKey(record.Path, record.Name)] = &record
	}

	return projects, secrets, identities, revocations, nil
}

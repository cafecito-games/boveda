// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
)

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

	previousKEK := bytes.Clone(v.activeKEK)
	previousKEKID := v.keyring.ActiveKEKID()

	if _, err := v.keyring.Rekey(newKEK, request.NewKEKID); err != nil {
		return model.RekeyResponse{}, fmt.Errorf("rekey keyring: %w", err)
	}

	rewrappedCount := 0
	if request.RewrapAll {
		if err := v.keyring.RotateProjectAndVaultDEKs(); err != nil {
			_, _ = v.keyring.Rekey(previousKEK, previousKEKID)
			return model.RekeyResponse{}, fmt.Errorf("rotate DEKs: %w", err)
		}

		for _, projectSlug := range slices.Sorted(maps.Keys(v.projects)) {
			project := v.projects[projectSlug]
			if err := v.persistProjectLocked(ctx, project); err != nil {
				return model.RekeyResponse{}, fmt.Errorf("rewrap project %q: %w", projectSlug, err)
			}
			rewrappedCount++

			for _, environmentSlug := range slices.Sorted(maps.Keys(v.secrets[projectSlug])) {
				secretMap := v.secrets[projectSlug][environmentSlug]
				for _, secretKey := range slices.Sorted(maps.Keys(secretMap)) {
					if err := v.persistSecretLocked(ctx, secretMap[secretKey]); err != nil {
						return model.RekeyResponse{}, fmt.Errorf("rewrap secret %q: %w", secretKey, err)
					}
					rewrappedCount++
				}
			}
		}

		for _, identityID := range slices.Sorted(maps.Keys(v.identities)) {
			if err := v.persistIdentityLocked(ctx, v.identities[identityID]); err != nil {
				return model.RekeyResponse{}, fmt.Errorf("rewrap identity %q: %w", identityID, err)
			}
			rewrappedCount++
		}

		if len(v.revocations) > 0 {
			if err := v.persistRevocationsLocked(ctx, v.revocations); err != nil {
				return model.RekeyResponse{}, fmt.Errorf("rewrap revocations: %w", err)
			}
			rewrappedCount++
		}
	}

	if err := v.persistKeyringLocked(ctx); err != nil {
		if !request.RewrapAll {
			_, _ = v.keyring.Rekey(previousKEK, previousKEKID)
		}
		return model.RekeyResponse{}, err
	}

	v.activeKEK = bytes.Clone(newKEK)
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
	for _, existing := range existingObjects {
		if _, keep := snapshot.Objects[existing.Key]; !keep {
			if err := v.store.Delete(ctx, existing.Key); err != nil {
				return fmt.Errorf("delete stale vault object %q during restore: %w", existing.Key, err)
			}
		}
	}

	for _, objectKey := range slices.Sorted(maps.Keys(snapshot.Objects)) {
		if err := v.store.Put(ctx, objectKey, snapshot.Objects[objectKey], jsonContentType); err != nil {
			return fmt.Errorf("restore vault object %q: %w", objectKey, err)
		}
	}

	privateKey, publicKey, _ := restoredKeyring.SigningKeys()
	v.keyring = restoredKeyring
	v.tokenSigner = auth.NewTokenSigner(privateKey, publicKey)
	v.projects = projects
	v.secrets = secrets
	v.identities = identities
	v.revocations = revocations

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

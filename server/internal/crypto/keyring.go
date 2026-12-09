// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// KeyringAAD binds the encrypted keyring blob to its logical purpose and schema version.
	KeyringAAD     = "keyring:v1"
	defaultKEKID   = "kek-v1"
	vaultDEKKeyID  = "vault-dek"
	auditDEKKeyID  = "audit-dek"
	signingIDBytes = 8

	// auditArchiveAADVersion is bound into every sealed audit archive so a future
	// format change cannot be passed off as this one.
	auditArchiveAADVersion = "audit-archive:v1"

	// maxRetainedDEKGenerations bounds how many superseded DEK generations the keyring
	// keeps so objects not yet re-encrypted stay readable. Retention is what makes
	// rotation and restore resumable: a run interrupted part-way leaves a mixture of
	// generations, and every one of them can still be opened.
	//
	// The bound is never enforced by discarding a key: a generation still present in
	// the store must never lose its key, so reaching the bound is an error that the
	// caller reports before committing anything. Operations that would grow retention
	// resume the pending work instead of superseding another generation, which keeps
	// the count at one in normal use.
	maxRetainedDEKGenerations = 8
)

// ErrProjectDEKNotFound is returned when a project does not have a Data Encryption Key in the keyring.
var ErrProjectDEKNotFound = errors.New("project DEK not found")

// KeyringData is the JSON payload stored encrypted under the active KEK at vault/meta/keyring.enc.
type KeyringData struct {
	ActiveKEKID string `json:"active_kek_id"`
	VaultDEK    []byte `json:"vault_dek"`
	AuditDEK    []byte `json:"audit_dek,omitempty"`
	// AuditSealedFrom is the UTC day from which this vault seals its audit archives.
	// Readers refuse an unsealed archive dated on or after it, so an attacker with
	// write access to the audit prefix cannot forge history by writing plaintext under
	// the legacy object-key suffix.
	AuditSealedFrom   string            `json:"audit_sealed_from,omitempty"`
	ProjectDEKs       map[string][]byte `json:"project_deks"`
	SigningPrivateKey []byte            `json:"signing_private_key"`
	SigningPublicKey  []byte            `json:"signing_public_key"`
	SigningKeyID      string            `json:"signing_key_id"`
	CreatedAt         time.Time         `json:"created_at"`
	RotatedAt         time.Time         `json:"rotated_at"`

	// RetiredVaultDEKs and RetiredProjectDEKs hold superseded keys, newest first, so
	// objects still encrypted under an earlier generation remain readable until they
	// are re-encrypted. They are dropped once a rotation completes in full.
	RetiredVaultDEKs   []([]byte)          `json:"retired_vault_deks,omitempty"`
	RetiredProjectDEKs map[string][][]byte `json:"retired_project_deks,omitempty"`
}

// Keyring manages the vault KEK, VaultDEK, per-project DEKs, and Ed25519 signing keys with thread safety.
type Keyring struct {
	mu   sync.RWMutex
	kek  []byte
	data KeyringData
}

// NewKeyring initializes a fresh keyring encrypted under kek with a new VaultDEK and Ed25519 signing keypair.
func NewKeyring(kek []byte, kekID string) (*Keyring, error) {
	if len(kek) != KeySize {
		return nil, fmt.Errorf("invalid KEK length %d: expected %d bytes", len(kek), KeySize)
	}
	resolvedKEKID := strings.TrimSpace(kekID)
	if resolvedKEKID == "" {
		resolvedKEKID = defaultKEKID
	}

	vaultDEK, err := GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("generate vault DEK: %w", err)
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate signing keypair: %w", err)
	}

	signingKeyID, err := GenerateRandomToken("sig_", signingIDBytes)
	if err != nil {
		return nil, fmt.Errorf("generate signing key ID: %w", err)
	}

	now := time.Now().UTC()
	return &Keyring{
		kek: bytes.Clone(kek),
		data: KeyringData{
			ActiveKEKID:       resolvedKEKID,
			VaultDEK:          vaultDEK,
			ProjectDEKs:       make(map[string][]byte),
			SigningPrivateKey: bytes.Clone(privateKey),
			SigningPublicKey:  bytes.Clone(publicKey),
			SigningKeyID:      signingKeyID,
			CreatedAt:         now,
			RotatedAt:         now,
		},
	}, nil
}

// UnmarshalKeyring decrypts and validates an encrypted keyring blob using kek.
func UnmarshalKeyring(kek []byte, blob []byte) (*Keyring, error) {
	if len(kek) != KeySize {
		return nil, fmt.Errorf("invalid KEK length %d: expected %d bytes", len(kek), KeySize)
	}

	plaintext, keyID, err := Open(kek, []byte(KeyringAAD), blob)
	if err != nil {
		return nil, fmt.Errorf("decrypt keyring: %w", err)
	}

	var data KeyringData
	if err := json.Unmarshal(plaintext, &data); err != nil {
		return nil, fmt.Errorf("decode keyring payload: %w", err)
	}
	if err := validateKeyringData(&data, keyID); err != nil {
		return nil, err
	}

	return &Keyring{
		kek:  bytes.Clone(kek),
		data: data,
	}, nil
}

func validateKeyringData(data *KeyringData, envelopeKeyID string) error {
	if len(data.VaultDEK) != KeySize {
		return fmt.Errorf("invalid vault DEK length %d: expected %d bytes", len(data.VaultDEK), KeySize)
	}
	if len(data.AuditDEK) != 0 && len(data.AuditDEK) != KeySize {
		return fmt.Errorf("invalid audit DEK length %d: expected %d bytes", len(data.AuditDEK), KeySize)
	}
	if data.AuditSealedFrom != "" {
		if _, err := time.Parse(auditSealedFromLayout, data.AuditSealedFrom); err != nil {
			return fmt.Errorf("invalid audit sealing cutover %q: %w", data.AuditSealedFrom, err)
		}
	}
	if len(data.SigningPrivateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid signing private key length %d: expected %d bytes", len(data.SigningPrivateKey), ed25519.PrivateKeySize)
	}
	if len(data.SigningPublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid signing public key length %d: expected %d bytes", len(data.SigningPublicKey), ed25519.PublicKeySize)
	}
	if data.ProjectDEKs == nil {
		data.ProjectDEKs = make(map[string][]byte)
	}
	for project, dek := range data.ProjectDEKs {
		if len(dek) != KeySize {
			return fmt.Errorf("invalid DEK length for project %q: got %d bytes, expected %d", project, len(dek), KeySize)
		}
	}
	if len(data.RetiredVaultDEKs) > maxRetainedDEKGenerations {
		return fmt.Errorf("keyring retains %d vault DEK generations: at most %d are allowed", len(data.RetiredVaultDEKs), maxRetainedDEKGenerations)
	}
	for index, dek := range data.RetiredVaultDEKs {
		if len(dek) != KeySize {
			return fmt.Errorf("invalid retired vault DEK length at index %d: got %d bytes, expected %d", index, len(dek), KeySize)
		}
	}
	for project, generations := range data.RetiredProjectDEKs {
		if len(generations) > maxRetainedDEKGenerations {
			return fmt.Errorf("keyring retains %d DEK generations for project %q: at most %d are allowed", len(generations), project, maxRetainedDEKGenerations)
		}
		for index, dek := range generations {
			if len(dek) != KeySize {
				return fmt.Errorf("invalid retired DEK length for project %q at index %d: got %d bytes, expected %d", project, index, len(dek), KeySize)
			}
		}
	}
	if strings.TrimSpace(data.ActiveKEKID) == "" {
		if strings.TrimSpace(envelopeKeyID) != "" {
			data.ActiveKEKID = envelopeKeyID
		} else {
			data.ActiveKEKID = defaultKEKID
		}
	}
	return nil
}

// Marshal encrypts the keyring payload under the active KEK using KeyringAAD.
func (k *Keyring) Marshal() ([]byte, error) {
	k.mu.RLock()
	encoded, err := json.Marshal(k.data)
	kek := bytes.Clone(k.kek)
	kekID := k.data.ActiveKEKID
	k.mu.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("encode keyring payload: %w", err)
	}
	return Seal(kek, kekID, []byte(KeyringAAD), encoded)
}

// ActiveKEKID returns the identifier of the currently active Master Key.
func (k *Keyring) ActiveKEKID() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.data.ActiveKEKID
}

// SigningKeys returns defensive copies of the Ed25519 signing keypair and its key ID.
func (k *Keyring) SigningKeys() (ed25519.PrivateKey, ed25519.PublicKey, string) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return ed25519.PrivateKey(bytes.Clone(k.data.SigningPrivateKey)),
		ed25519.PublicKey(bytes.Clone(k.data.SigningPublicKey)),
		k.data.SigningKeyID
}

// EnsureProjectDEK returns the existing DEK for project or generates and stores a fresh 32-byte DEK.
func (k *Keyring) EnsureProjectDEK(project string) ([]byte, bool, error) {
	if strings.TrimSpace(project) == "" {
		return nil, false, errors.New("project slug is required")
	}

	k.mu.RLock()
	if existing, ok := k.data.ProjectDEKs[project]; ok {
		copied := bytes.Clone(existing)
		k.mu.RUnlock()
		return copied, false, nil
	}
	k.mu.RUnlock()

	k.mu.Lock()
	defer k.mu.Unlock()
	if existing, ok := k.data.ProjectDEKs[project]; ok {
		return bytes.Clone(existing), false, nil
	}
	dek, err := GenerateKey()
	if err != nil {
		return nil, false, fmt.Errorf("generate DEK for project %q: %w", project, err)
	}
	k.data.ProjectDEKs[project] = dek
	return bytes.Clone(dek), true, nil
}

// ProjectDEK returns a defensive copy of the DEK for project, or ErrProjectDEKNotFound if absent.
func (k *Keyring) ProjectDEK(project string) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	dek, ok := k.data.ProjectDEKs[project]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrProjectDEKNotFound, project)
	}
	return bytes.Clone(dek), nil
}

// DeleteProjectDEK removes the DEK for project if present and reports whether it existed.
func (k *Keyring) DeleteProjectDEK(project string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.data.ProjectDEKs[project]; !ok {
		return false
	}
	delete(k.data.ProjectDEKs, project)
	delete(k.data.RetiredProjectDEKs, project)
	return true
}

// auditSealedFromLayout is the day granularity of the sealing cutover, matching the
// date components of an audit archive's object key.
const auditSealedFromLayout = "2006-01-02"

// ErrAuditDEKNotFound reports that the keyring holds no audit DEK, so audit archives
// can be neither sealed nor opened.
var ErrAuditDEKNotFound = errors.New("keyring holds no audit DEK")

// EnsureAuditDEK returns the audit archive Data Encryption Key, generating it on first
// use, and reports whether it was created. The audit key is deliberately excluded from
// DEK rotation: archives are immutable and are never re-encrypted, so rotating this key
// would make existing audit history unreadable.
func (k *Keyring) EnsureAuditDEK(now time.Time) ([]byte, bool, error) {
	k.mu.RLock()
	if len(k.data.AuditDEK) == KeySize {
		existing := bytes.Clone(k.data.AuditDEK)
		k.mu.RUnlock()
		return existing, false, nil
	}
	k.mu.RUnlock()

	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.data.AuditDEK) == KeySize {
		return bytes.Clone(k.data.AuditDEK), false, nil
	}
	dek, err := GenerateKey()
	if err != nil {
		return nil, false, fmt.Errorf("generate audit DEK: %w", err)
	}
	k.data.AuditDEK = dek
	// Archives this vault wrote before today are plaintext and keep being read. From
	// today on every archive is sealed, so an unsealed one is not ours.
	k.data.AuditSealedFrom = now.UTC().Format(auditSealedFromLayout)
	return bytes.Clone(dek), true, nil
}

// SealedArchivesFrom reports the UTC day from which this vault seals its audit
// archives. Readers use it to refuse an unsealed archive dated on or after that day.
func (k *Keyring) SealedArchivesFrom() (time.Time, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.data.AuditSealedFrom == "" {
		return time.Time{}, false
	}
	cutover, err := time.Parse(auditSealedFromLayout, k.data.AuditSealedFrom)
	if err != nil {
		return time.Time{}, false
	}
	return cutover.UTC(), true
}

// SealArchive encrypts an audit archive under the audit DEK, binding the archive's
// object key and format version as additional authenticated data. Rewriting an archive
// under a different object key, or under a different date prefix, therefore fails
// authentication rather than being accepted as that archive.
// It does not create the key: EnsureAuditDEK runs when the vault opens, and generating
// one here would seal archives under a key no persisted keyring holds.
func (k *Keyring) SealArchive(objectKey string, plaintext []byte) ([]byte, error) {
	k.mu.RLock()
	dek := bytes.Clone(k.data.AuditDEK)
	k.mu.RUnlock()
	if len(dek) != KeySize {
		return nil, ErrAuditDEKNotFound
	}
	return Seal(dek, auditDEKKeyID, []byte(auditArchiveAAD(objectKey)), plaintext)
}

// OpenArchive decrypts and authenticates an audit archive sealed by SealArchive.
func (k *Keyring) OpenArchive(objectKey string, blob []byte) ([]byte, error) {
	k.mu.RLock()
	dek := bytes.Clone(k.data.AuditDEK)
	k.mu.RUnlock()
	if len(dek) != KeySize {
		return nil, errors.New("audit DEK is not initialized")
	}
	plaintext, _, err := Open(dek, []byte(auditArchiveAAD(objectKey)), blob)
	return plaintext, err
}

func auditArchiveAAD(objectKey string) string {
	return auditArchiveAADVersion + "|" + objectKey
}

// VaultDEK returns a defensive copy of the vault-wide Data Encryption Key.
func (k *Keyring) VaultDEK() []byte {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return bytes.Clone(k.data.VaultDEK)
}

// SealVaultObject encrypts a vault-level object (e.g. identity or revocation list) under the VaultDEK.
func (k *Keyring) SealVaultObject(aad string, plaintext []byte) ([]byte, error) {
	dek := k.VaultDEK()
	return Seal(dek, vaultDEKKeyID, []byte(aad), plaintext)
}

// OpenVaultObject decrypts a vault-level object under the VaultDEK, falling back to
// retained generations so an object not yet re-encrypted after a rotation still opens.
func (k *Keyring) OpenVaultObject(aad string, blob []byte) ([]byte, error) {
	k.mu.RLock()
	candidates := make([][]byte, 0, 1+len(k.data.RetiredVaultDEKs))
	candidates = append(candidates, bytes.Clone(k.data.VaultDEK))
	for _, retired := range k.data.RetiredVaultDEKs {
		candidates = append(candidates, bytes.Clone(retired))
	}
	k.mu.RUnlock()
	return openWithCandidates(candidates, aad, blob)
}

// OpenVaultObjectWithActiveKey decrypts a vault-scoped object under the active vault
// DEK only, without falling back to retained generations. Callers use it to prove that
// an object no longer depends on a superseded key.
func (k *Keyring) OpenVaultObjectWithActiveKey(aad string, blob []byte) ([]byte, error) {
	k.mu.RLock()
	active := bytes.Clone(k.data.VaultDEK)
	k.mu.RUnlock()
	if len(active) != KeySize {
		return nil, errors.New("keyring holds no active vault DEK")
	}
	return openWithCandidates([][]byte{active}, aad, blob)
}

// OpenProjectObjectWithActiveKey decrypts a project-scoped object under the project's
// active DEK only, without falling back to retained generations.
func (k *Keyring) OpenProjectObjectWithActiveKey(project, aad string, blob []byte) ([]byte, error) {
	k.mu.RLock()
	active, hasActive := k.data.ProjectDEKs[project]
	activeClone := bytes.Clone(active)
	k.mu.RUnlock()
	if !hasActive {
		return nil, fmt.Errorf("%w: %s", ErrProjectDEKNotFound, project)
	}
	return openWithCandidates([][]byte{activeClone}, aad, blob)
}

func openWithCandidates(candidates [][]byte, aad string, blob []byte) ([]byte, error) {
	var firstErr error
	for _, dek := range candidates {
		plaintext, _, err := Open(dek, []byte(aad), blob)
		if err == nil {
			return plaintext, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("no data encryption key available")
	}
	return nil, firstErr
}

// SealProjectObject encrypts a project-scoped object under the project's DEK.
func (k *Keyring) SealProjectObject(project, aad string, plaintext []byte) ([]byte, error) {
	dek, err := k.ProjectDEK(project)
	if err != nil {
		return nil, err
	}
	return Seal(dek, "project-dek:"+project, []byte(aad), plaintext)
}

// OpenProjectObject decrypts a project-scoped object under the project's DEK, falling
// back to retained generations for objects not yet re-encrypted after a rotation.
func (k *Keyring) OpenProjectObject(project, aad string, blob []byte) ([]byte, error) {
	k.mu.RLock()
	// A project can have retained generations but no active DEK: a restore whose
	// snapshot predates the project drops the active key while its objects are still
	// in the store, so the retained key is the only one that opens them.
	active, hasActive := k.data.ProjectDEKs[project]
	retired := k.data.RetiredProjectDEKs[project]
	if !hasActive && len(retired) == 0 {
		k.mu.RUnlock()
		return nil, fmt.Errorf("%w: %s", ErrProjectDEKNotFound, project)
	}
	candidates := make([][]byte, 0, 1+len(retired))
	if hasActive {
		candidates = append(candidates, bytes.Clone(active))
	}
	for _, dek := range retired {
		candidates = append(candidates, bytes.Clone(dek))
	}
	k.mu.RUnlock()
	return openWithCandidates(candidates, aad, blob)
}

// Rekey swaps the active Master Key (KEK) so subsequent Marshal calls wrap the keyring under newKEK.
func (k *Keyring) Rekey(newKEK []byte, newKEKID string) (string, error) {
	if len(newKEK) != KeySize {
		return "", fmt.Errorf("invalid new KEK length %d: expected %d bytes", len(newKEK), KeySize)
	}
	resolvedID := strings.TrimSpace(newKEKID)
	if resolvedID == "" {
		generated, err := GenerateRandomToken("kek-", 6)
		if err != nil {
			return "", fmt.Errorf("generate new KEK ID: %w", err)
		}
		resolvedID = generated
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	previousKEKID := k.data.ActiveKEKID
	k.kek = bytes.Clone(newKEK)
	k.data.ActiveKEKID = resolvedID
	k.data.RotatedAt = time.Now().UTC()
	return previousKEKID, nil
}

// RotateProjectAndVaultDEKs generates fresh VaultDEK and per-project DEKs atomically in
// memory, retaining the superseded generation so objects still encrypted under it stay
// readable. Callers persist the marshaled keyring before re-encrypting objects, then call
// DropRetiredDEKs once every object has been rewritten.
func (k *Keyring) RotateProjectAndVaultDEKs() error {
	k.mu.Lock()
	defer k.mu.Unlock()

	newVaultDEK, err := GenerateKey()
	if err != nil {
		return fmt.Errorf("rotate vault DEK: %w", err)
	}

	newProjectDEKs := make(map[string][]byte, len(k.data.ProjectDEKs))
	for project := range k.data.ProjectDEKs {
		newDEK, err := GenerateKey()
		if err != nil {
			return fmt.Errorf("rotate DEK for project %q: %w", project, err)
		}
		newProjectDEKs[project] = newDEK
	}

	retiredVaultDEKs, err := retainGenerations(k.data.RetiredVaultDEKs, k.data.VaultDEK)
	if err != nil {
		return fmt.Errorf("retain superseded vault DEK: %w", err)
	}
	retiredProjectDEKs := make(map[string][][]byte, len(newProjectDEKs))
	for project := range newProjectDEKs {
		retired, retainErr := retainGenerations(k.data.RetiredProjectDEKs[project], k.data.ProjectDEKs[project])
		if retainErr != nil {
			return fmt.Errorf("retain superseded DEK for project %q: %w", project, retainErr)
		}
		retiredProjectDEKs[project] = retired
	}
	k.data.RetiredVaultDEKs = retiredVaultDEKs
	k.data.RetiredProjectDEKs = retiredProjectDEKs

	k.data.VaultDEK = newVaultDEK
	k.data.ProjectDEKs = newProjectDEKs
	k.data.RotatedAt = time.Now().UTC()
	return nil
}

// ErrRetentionExhausted reports that retaining another superseded generation would
// exceed maxRetainedDEKGenerations. Discarding a key instead is not an option: a
// generation still present in the store would become unreadable. Callers surface this
// before committing, so the operator can complete the pending operation first.
var ErrRetentionExhausted = errors.New("keyring cannot retain another superseded key generation; complete the pending rekey or restore first")

// retainGenerations merges superseded keys into generations, newest first, skipping any
// key already retained. It never discards a key to stay within the bound; exceeding it
// is an error.
func retainGenerations(generations [][]byte, superseded ...[]byte) ([][]byte, error) {
	retained := make([][]byte, 0, len(generations)+len(superseded))
	for _, candidate := range superseded {
		if len(candidate) != KeySize || containsKey(retained, candidate) {
			continue
		}
		retained = append(retained, bytes.Clone(candidate))
	}
	for _, existing := range generations {
		if containsKey(retained, existing) {
			continue
		}
		retained = append(retained, bytes.Clone(existing))
	}
	if len(retained) > maxRetainedDEKGenerations {
		return nil, ErrRetentionExhausted
	}
	return retained, nil
}

func containsKey(generations [][]byte, candidate []byte) bool {
	for _, existing := range generations {
		if bytes.Equal(existing, candidate) {
			return true
		}
	}
	return false
}

// RetainDEKsFrom records other's keys as retired generations of k, so a keyring taken
// from a snapshot can still open objects written under the generation it replaces.
//
// Both other's active keys and the generations other had itself retained are carried
// over. Omitting the latter would discard keys an interrupted operation still needs:
// a run that resumes from a fresh copy of the same snapshot sees active keys that
// already match and would otherwise retain nothing, abandoning the objects the earlier
// run never reached.
func (k *Keyring) RetainDEKsFrom(other *Keyring) error {
	if other == nil {
		return nil
	}
	other.mu.RLock()
	supersededVaultDEKs := make([][]byte, 0, 1+len(other.data.RetiredVaultDEKs))
	supersededVaultDEKs = append(supersededVaultDEKs, bytes.Clone(other.data.VaultDEK))
	for _, dek := range other.data.RetiredVaultDEKs {
		supersededVaultDEKs = append(supersededVaultDEKs, bytes.Clone(dek))
	}
	supersededProjectDEKs := make(map[string][][]byte, len(other.data.ProjectDEKs))
	for project, dek := range other.data.ProjectDEKs {
		supersededProjectDEKs[project] = append(supersededProjectDEKs[project], bytes.Clone(dek))
	}
	for project, generations := range other.data.RetiredProjectDEKs {
		for _, dek := range generations {
			supersededProjectDEKs[project] = append(supersededProjectDEKs[project], bytes.Clone(dek))
		}
	}
	other.mu.RUnlock()

	k.mu.Lock()
	defer k.mu.Unlock()

	retiredVaultDEKs, err := retainGenerations(k.data.RetiredVaultDEKs, filterSupersededKeys(k.data.VaultDEK, supersededVaultDEKs)...)
	if err != nil {
		return fmt.Errorf("retain superseded vault DEKs: %w", err)
	}
	retiredProjectDEKs := make(map[string][][]byte, len(k.data.RetiredProjectDEKs)+len(supersededProjectDEKs))
	for project, generations := range k.data.RetiredProjectDEKs {
		retiredProjectDEKs[project] = cloneGenerations(generations)
	}
	for project, superseded := range supersededProjectDEKs {
		retained, retainErr := retainGenerations(
			retiredProjectDEKs[project],
			filterSupersededKeys(k.data.ProjectDEKs[project], superseded)...,
		)
		if retainErr != nil {
			return fmt.Errorf("retain superseded DEKs for project %q: %w", project, retainErr)
		}
		if len(retained) == 0 {
			continue
		}
		retiredProjectDEKs[project] = retained
	}

	k.data.RetiredVaultDEKs = retiredVaultDEKs
	k.data.RetiredProjectDEKs = retiredProjectDEKs
	return nil
}

// filterSupersededKeys drops any candidate that is already k's active key, which needs
// no retention, and any malformed entry.
func filterSupersededKeys(active []byte, candidates [][]byte) [][]byte {
	filtered := make([][]byte, 0, len(candidates))
	for _, candidate := range candidates {
		if len(candidate) != KeySize || bytes.Equal(candidate, active) {
			continue
		}
		filtered = append(filtered, candidate)
	}
	return filtered
}

// AdoptAuditDEKFrom copies other's audit DEK into k when k has none or holds a
// different one. Audit archives live outside the backup prefix, so they always belong
// to the live vault: a keyring loaded from a snapshot must take over the live audit key
// rather than orphan every sealed archive in the store.
func (k *Keyring) AdoptAuditDEKFrom(other *Keyring) bool {
	if other == nil {
		return false
	}
	other.mu.RLock()
	liveAuditDEK := bytes.Clone(other.data.AuditDEK)
	liveSealedFrom := other.data.AuditSealedFrom
	other.mu.RUnlock()

	if len(liveAuditDEK) != KeySize {
		return false
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	if bytes.Equal(k.data.AuditDEK, liveAuditDEK) && k.data.AuditSealedFrom == liveSealedFrom {
		return false
	}
	k.data.AuditDEK = liveAuditDEK
	k.data.AuditSealedFrom = liveSealedFrom
	return true
}

// RetentionState is the set of superseded DEK generations a keyring holds. Capturing it
// lets a caller restore exactly that set later, rather than discarding every generation
// including ones it did not add.
type RetentionState struct {
	vaultDEKs   [][]byte
	projectDEKs map[string][][]byte
}

// RetentionState captures the generations k currently retains.
func (k *Keyring) RetentionState() RetentionState {
	k.mu.RLock()
	defer k.mu.RUnlock()
	state := RetentionState{
		vaultDEKs:   cloneGenerations(k.data.RetiredVaultDEKs),
		projectDEKs: make(map[string][][]byte, len(k.data.RetiredProjectDEKs)),
	}
	for project, generations := range k.data.RetiredProjectDEKs {
		state.projectDEKs[project] = cloneGenerations(generations)
	}
	return state
}

// SetRetentionState replaces k's retained generations with exactly those in state,
// reporting whether anything changed. Callers use it to give back the generations they
// borrowed while leaving the ones the keyring arrived with in place.
func (k *Keyring) SetRetentionState(state RetentionState) bool {
	k.mu.Lock()
	defer k.mu.Unlock()

	restoredVaultDEKs := cloneGenerations(state.vaultDEKs)
	restoredProjectDEKs := make(map[string][][]byte, len(state.projectDEKs))
	for project, generations := range state.projectDEKs {
		if len(generations) == 0 {
			continue
		}
		restoredProjectDEKs[project] = cloneGenerations(generations)
	}

	if retentionEqual(k.data.RetiredVaultDEKs, restoredVaultDEKs) &&
		projectRetentionEqual(k.data.RetiredProjectDEKs, restoredProjectDEKs) {
		return false
	}
	k.data.RetiredVaultDEKs = restoredVaultDEKs
	k.data.RetiredProjectDEKs = restoredProjectDEKs
	return true
}

func retentionEqual(left, right [][]byte) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if !bytes.Equal(left[index], right[index]) {
			return false
		}
	}
	return true
}

func projectRetentionEqual(left, right map[string][][]byte) bool {
	if len(left) != len(right) {
		return false
	}
	for project, generations := range left {
		if !retentionEqual(generations, right[project]) {
			return false
		}
	}
	return true
}

// DropRetiredDEKs discards every retained generation. Callers invoke it only after every
// object has been re-encrypted under the active keys and that write has been persisted.
func (k *Keyring) DropRetiredDEKs() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.data.RetiredVaultDEKs) == 0 && len(k.data.RetiredProjectDEKs) == 0 {
		return false
	}
	k.data.RetiredVaultDEKs = nil
	k.data.RetiredProjectDEKs = nil
	return true
}

// RetiredGenerationCount reports how many superseded generations the keyring retains.
func (k *Keyring) RetiredGenerationCount() int {
	k.mu.RLock()
	defer k.mu.RUnlock()
	count := len(k.data.RetiredVaultDEKs)
	for _, generations := range k.data.RetiredProjectDEKs {
		count += len(generations)
	}
	return count
}

// State returns a deep copy of the keyring's key material, so a caller that mutates the
// keyring in memory can restore it when the matching persistence fails.
func (k *Keyring) State() *KeyringState {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return &KeyringState{kek: bytes.Clone(k.kek), data: cloneKeyringData(k.data)}
}

// RestoreState reverts the keyring to a snapshot taken by State.
func (k *Keyring) RestoreState(state *KeyringState) {
	if state == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.kek = bytes.Clone(state.kek)
	k.data = cloneKeyringData(state.data)
}

// KeyringState is an opaque snapshot of a keyring's key material.
type KeyringState struct {
	kek  []byte
	data KeyringData
}

func cloneKeyringData(data KeyringData) KeyringData {
	cloned := data
	cloned.VaultDEK = bytes.Clone(data.VaultDEK)
	cloned.AuditDEK = bytes.Clone(data.AuditDEK)
	cloned.SigningPrivateKey = bytes.Clone(data.SigningPrivateKey)
	cloned.SigningPublicKey = bytes.Clone(data.SigningPublicKey)
	cloned.ProjectDEKs = make(map[string][]byte, len(data.ProjectDEKs))
	for project, dek := range data.ProjectDEKs {
		cloned.ProjectDEKs[project] = bytes.Clone(dek)
	}
	cloned.RetiredVaultDEKs = cloneGenerations(data.RetiredVaultDEKs)
	if data.RetiredProjectDEKs != nil {
		cloned.RetiredProjectDEKs = make(map[string][][]byte, len(data.RetiredProjectDEKs))
		for project, generations := range data.RetiredProjectDEKs {
			cloned.RetiredProjectDEKs[project] = cloneGenerations(generations)
		}
	}
	return cloned
}

func cloneGenerations(generations [][]byte) [][]byte {
	if generations == nil {
		return nil
	}
	cloned := make([][]byte, 0, len(generations))
	for _, dek := range generations {
		cloned = append(cloned, bytes.Clone(dek))
	}
	return cloned
}

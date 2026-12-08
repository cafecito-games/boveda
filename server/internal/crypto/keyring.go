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
	signingIDBytes = 8
)

// ErrProjectDEKNotFound is returned when a project does not have a Data Encryption Key in the keyring.
var ErrProjectDEKNotFound = errors.New("project DEK not found")

// KeyringData is the JSON payload stored encrypted under the active KEK at vault/meta/keyring.enc.
type KeyringData struct {
	ActiveKEKID       string            `json:"active_kek_id"`
	VaultDEK          []byte            `json:"vault_dek"`
	ProjectDEKs       map[string][]byte `json:"project_deks"`
	SigningPrivateKey []byte            `json:"signing_private_key"`
	SigningPublicKey  []byte            `json:"signing_public_key"`
	SigningKeyID      string            `json:"signing_key_id"`
	CreatedAt         time.Time         `json:"created_at"`
	RotatedAt         time.Time         `json:"rotated_at"`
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
	return true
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

// OpenVaultObject decrypts a vault-level object under the VaultDEK.
func (k *Keyring) OpenVaultObject(aad string, blob []byte) ([]byte, error) {
	dek := k.VaultDEK()
	plaintext, _, err := Open(dek, []byte(aad), blob)
	return plaintext, err
}

// SealProjectObject encrypts a project-scoped object under the project's DEK.
func (k *Keyring) SealProjectObject(project, aad string, plaintext []byte) ([]byte, error) {
	dek, err := k.ProjectDEK(project)
	if err != nil {
		return nil, err
	}
	return Seal(dek, "project-dek:"+project, []byte(aad), plaintext)
}

// OpenProjectObject decrypts a project-scoped object under the project's DEK.
func (k *Keyring) OpenProjectObject(project, aad string, blob []byte) ([]byte, error) {
	dek, err := k.ProjectDEK(project)
	if err != nil {
		return nil, err
	}
	plaintext, _, err := Open(dek, []byte(aad), blob)
	return plaintext, err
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

// RotateProjectAndVaultDEKs generates fresh VaultDEK and per-project DEKs atomically in memory.
// Callers must re-encrypt all vault objects and persist the marshaled keyring after invoking this method.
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

	k.data.VaultDEK = newVaultDEK
	k.data.ProjectDEKs = newProjectDEKs
	k.data.RotatedAt = time.Now().UTC()
	return nil
}

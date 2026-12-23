// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package credstore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/cafecito-games/boveda/server/internal/crypto"
)

const (
	encryptedVaultVersion = 1

	kdfAlgorithmArgon2id = "argon2id"
	kdfAlgorithmKeyFile  = "keyfile"

	defaultVaultArgon2MemoryKiB uint32 = 64 * 1024 // 64 MiB
	defaultVaultArgon2Time      uint32 = 3
	defaultVaultArgon2Threads   uint8  = 4
	minVaultArgon2MemoryKiB     uint32 = 8 * 1024
	maxVaultArgon2MemoryKiB     uint32 = 1 << 20 // 1 GiB ceiling
	maxVaultArgon2Time          uint32 = 100
	maxVaultArgon2Threads       uint8  = 64
	vaultArgon2SaltBytes               = 16

	vaultKeyID          = "cli-vault-v1"
	vaultVerifierMarker = "boveda-cli-vault-verifier:v1"
)

// PassphrasePrompter prompts an interactive user for the encrypted-file vault passphrase.
// When confirm is true (creating a new vault file), it asks the user to confirm the passphrase.
type PassphrasePrompter func(confirm bool) (string, error)

// FileOptions configures the encrypted-file credential backend.
type FileOptions struct {
	Path               string
	Passphrase         string
	PassphraseFilePath string
	KeyFilePath        string
	Stdin              io.Reader
	Stderr             io.Writer
	Prompt             PassphrasePrompter

	// Optional Argon2id overrides for unit tests. Zero values use secure defaults.
	Argon2MemoryKiB uint32
	Argon2Time      uint32
	Argon2Threads   uint8
}

type encryptedVaultKDF struct {
	Algorithm string `json:"algorithm"`
	Salt      string `json:"salt,omitempty"`
	MemoryKiB uint32 `json:"memory_kib,omitempty"`
	Time      uint32 `json:"time,omitempty"`
	Threads   uint8  `json:"threads,omitempty"`
}

type encryptedVaultFile struct {
	Version  int                        `json:"version"`
	KDF      encryptedVaultKDF          `json:"kdf"`
	Verifier crypto.Envelope            `json:"verifier"`
	Entries  map[string]crypto.Envelope `json:"entries"`
}

// FileBackend encrypts local CLI credentials on disk using XChaCha20-Poly1305 with
// AAD binding vault metadata and account identifiers, keyed via Argon2id passphrase
// derivation or a dedicated 32-byte keyfile.
type FileBackend struct {
	options FileOptions
}

// NewFileBackend constructs an encrypted-file credential backend.
func NewFileBackend(options FileOptions) *FileBackend {
	return &FileBackend{options: options}
}

func (f *FileBackend) Name() BackendName {
	return BackendFile
}

func (f *FileBackend) Description() string {
	return "Encrypted file vault (XChaCha20-Poly1305 + Argon2id or dedicated keyfile, mode 0600)"
}

// Path returns the configured encrypted vault file path.
func (f *FileBackend) Path() string {
	return strings.TrimSpace(f.options.Path)
}

// Available reports whether the encrypted-file vault path is configured and describes its key source.
func (f *FileBackend) Available(_ context.Context) (bool, string) {
	path := f.Path()
	if path == "" {
		return false, "encrypted file vault path could not be resolved"
	}
	switch {
	case strings.TrimSpace(f.options.KeyFilePath) != "":
		return true, fmt.Sprintf("encrypted file vault at %s (keyfile configured)", path)
	case strings.TrimSpace(f.options.PassphraseFilePath) != "":
		return true, fmt.Sprintf("encrypted file vault at %s (passphrase file configured)", path)
	case f.options.Passphrase != "":
		return true, fmt.Sprintf("encrypted file vault at %s (passphrase configured via environment)", path)
	case f.options.Prompt != nil || canPromptInteractive(f.options.Stdin):
		return true, fmt.Sprintf("encrypted file vault at %s (interactive passphrase prompt)", path)
	default:
		return true, fmt.Sprintf("encrypted file vault at %s (set BOVEDA_VAULT_PASSPHRASE, BOVEDA_VAULT_PASSPHRASE_FILE, or BOVEDA_VAULT_KEY_FILE)", path)
	}
}

// ProbeMetadata inspects the encrypted-file vault without following symlinks,
// prompting for a passphrase, decrypting entries, or mutating disk state.
func (f *FileBackend) ProbeMetadata(_ context.Context) BackendProbe {
	path := f.Path()
	if path == "" {
		return BackendProbe{
			Name:       f.Name(),
			State:      ProbeStateUnavailable,
			ReasonCode: "file_vault_path_missing",
		}
	}

	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if strings.TrimSpace(f.options.KeyFilePath) != "" ||
				strings.TrimSpace(f.options.PassphraseFilePath) != "" ||
				f.options.Passphrase != "" {
				return BackendProbe{
					Name:       f.Name(),
					State:      ProbeStateReady,
					ReasonCode: "file_vault_uninitialized_ready",
				}
			}
			return BackendProbe{
				Name:       f.Name(),
				State:      ProbeStateReady,
				ReasonCode: "file_vault_uninitialized",
			}
		}
		return BackendProbe{
			Name:       f.Name(),
			State:      ProbeStateUnknown,
			ReasonCode: "file_vault_unreadable",
		}
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return BackendProbe{
			Name:       f.Name(),
			State:      ProbeStateMalformed,
			ReasonCode: "file_vault_symlink",
		}
	}
	if !info.Mode().IsRegular() {
		return BackendProbe{
			Name:       f.Name(),
			State:      ProbeStateMalformed,
			ReasonCode: "file_vault_non_regular",
		}
	}

	vaultFile, _, err := f.loadVaultFile()
	if err != nil {
		return BackendProbe{
			Name:       f.Name(),
			State:      ProbeStateMalformed,
			ReasonCode: "file_vault_malformed",
		}
	}

	switch vaultFile.KDF.Algorithm {
	case kdfAlgorithmKeyFile:
		if strings.TrimSpace(f.options.KeyFilePath) != "" {
			return BackendProbe{
				Name:       f.Name(),
				State:      ProbeStateReady,
				ReasonCode: "file_vault_keyfile_configured",
			}
		}
		return BackendProbe{
			Name:       f.Name(),
			State:      ProbeStateLocked,
			ReasonCode: "file_vault_keyfile_unset",
		}
	case kdfAlgorithmArgon2id:
		if strings.TrimSpace(f.options.PassphraseFilePath) != "" || f.options.Passphrase != "" {
			return BackendProbe{
				Name:       f.Name(),
				State:      ProbeStateReady,
				ReasonCode: "file_vault_passphrase_configured",
			}
		}
		return BackendProbe{
			Name:       f.Name(),
			State:      ProbeStateLocked,
			ReasonCode: "file_vault_locked",
		}
	default:
		return BackendProbe{
			Name:       f.Name(),
			State:      ProbeStateMalformed,
			ReasonCode: "file_vault_malformed",
		}
	}
}

// PreflightWrite verifies the encrypted-file vault can be opened or initialized
// with the configured key material without modifying disk state.
func (f *FileBackend) PreflightWrite(_ context.Context) error {
	path := f.Path()
	if path == "" {
		return fmt.Errorf("%w: encrypted file vault path is empty", ErrUnavailable)
	}

	directory := filepath.Dir(path)
	if info, err := os.Stat(directory); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%w: encrypted file vault parent %q is not a directory", ErrUnavailable, directory)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect vault directory %q: %w", directory, err)
	}

	vaultFile, exists, err := f.loadVaultFile()
	if err != nil {
		return err
	}
	if exists {
		if vaultFile.KDF.Algorithm == kdfAlgorithmArgon2id &&
			strings.TrimSpace(f.options.PassphraseFilePath) == "" &&
			f.options.Passphrase == "" {
			if f.options.Prompt != nil || canPromptInteractive(f.options.Stdin) {
				// Avoid prompting interactively twice during preflight and commit.
				return nil
			}
		}
		key, err := f.deriveKeyForExistingVault(vaultFile.KDF)
		if err != nil {
			return err
		}
		defer clear(key)
		return verifyVaultKey(key, vaultFile)
	}

	if strings.TrimSpace(f.options.KeyFilePath) != "" {
		key, err := readVaultKeyFile(f.options.KeyFilePath)
		if err != nil {
			return err
		}
		clear(key)
		return nil
	}
	if strings.TrimSpace(f.options.PassphraseFilePath) != "" {
		passphrase, err := readVaultPassphraseFile(f.options.PassphraseFilePath)
		if err != nil {
			return err
		}
		clear(passphrase)
		return nil
	}
	if f.options.Passphrase != "" || f.options.Prompt != nil || canPromptInteractive(f.options.Stdin) {
		return nil
	}
	return fmt.Errorf(
		"%w: encrypted file vault requires a passphrase or key: set BOVEDA_VAULT_PASSPHRASE, BOVEDA_VAULT_PASSPHRASE_FILE, or BOVEDA_VAULT_KEY_FILE (or run in an interactive terminal)",
		ErrLocked,
	)
}

// Get decrypts and returns a credential from the encrypted-file vault.
func (f *FileBackend) Get(_ context.Context, account string) (string, error) {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return "", errors.New("vault account name cannot be empty")
	}

	vaultFile, exists, err := f.loadVaultFile()
	if err != nil {
		return "", err
	}
	if !exists {
		return "", ErrNotFound
	}

	key, err := f.deriveKeyForExistingVault(vaultFile.KDF)
	if err != nil {
		return "", err
	}
	defer clear(key)

	if err := verifyVaultKey(key, vaultFile); err != nil {
		return "", err
	}

	envelope, exists := vaultFile.Entries[trimmedAccount]
	if !exists {
		return "", ErrNotFound
	}
	plaintext, err := openVaultEnvelope(key, vaultFile.Version, vaultFile.KDF, entryAADTarget(trimmedAccount), envelope)
	if err != nil {
		return "", fmt.Errorf("decrypt credential for %q: %w", trimmedAccount, err)
	}
	defer clear(plaintext)
	return string(plaintext), nil
}

// Set encrypts and atomically persists a credential into the encrypted-file vault.
func (f *FileBackend) Set(_ context.Context, account, secret string) error {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return errors.New("vault account name cannot be empty")
	}
	path := f.Path()
	if path == "" {
		return fmt.Errorf("%w: encrypted file vault path is empty", ErrUnavailable)
	}

	unlock, err := lockVaultFile(path)
	if err != nil {
		return err
	}
	defer unlock()

	vaultFile, exists, err := f.loadVaultFile()
	if err != nil {
		return err
	}

	var key []byte
	if exists {
		key, err = f.deriveKeyForExistingVault(vaultFile.KDF)
		if err != nil {
			return err
		}
		defer clear(key)
		if err := verifyVaultKey(key, vaultFile); err != nil {
			return err
		}
	} else {
		var kdf encryptedVaultKDF
		key, kdf, err = f.createKeyForNewVault()
		if err != nil {
			return err
		}
		defer clear(key)

		verifier, err := sealVaultEnvelope(key, encryptedVaultVersion, kdf, verifierAADTarget, []byte(vaultVerifierMarker))
		if err != nil {
			return fmt.Errorf("seal vault verifier: %w", err)
		}
		vaultFile = encryptedVaultFile{
			Version:  encryptedVaultVersion,
			KDF:      kdf,
			Verifier: verifier,
			Entries:  make(map[string]crypto.Envelope),
		}
	}

	secretBytes := []byte(secret)
	defer clear(secretBytes)
	envelope, err := sealVaultEnvelope(key, vaultFile.Version, vaultFile.KDF, entryAADTarget(trimmedAccount), secretBytes)
	if err != nil {
		return fmt.Errorf("encrypt credential for %q: %w", trimmedAccount, err)
	}
	if vaultFile.Entries == nil {
		vaultFile.Entries = make(map[string]crypto.Envelope)
	}
	vaultFile.Entries[trimmedAccount] = envelope
	return f.saveVaultFile(vaultFile)
}

// Delete removes a credential from the encrypted-file vault after verifying the vault key.
func (f *FileBackend) Delete(_ context.Context, account string) error {
	trimmedAccount := strings.TrimSpace(account)
	if trimmedAccount == "" {
		return errors.New("vault account name cannot be empty")
	}
	path := f.Path()
	if path == "" {
		return fmt.Errorf("%w: encrypted file vault path is empty", ErrUnavailable)
	}

	unlock, err := lockVaultFile(path)
	if err != nil {
		return err
	}
	defer unlock()

	vaultFile, exists, err := f.loadVaultFile()
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}

	key, err := f.deriveKeyForExistingVault(vaultFile.KDF)
	if err != nil {
		return err
	}
	defer clear(key)

	if err := verifyVaultKey(key, vaultFile); err != nil {
		return err
	}
	if _, exists := vaultFile.Entries[trimmedAccount]; !exists {
		return ErrNotFound
	}
	delete(vaultFile.Entries, trimmedAccount)
	return f.saveVaultFile(vaultFile)
}

func (f *FileBackend) loadVaultFile() (encryptedVaultFile, bool, error) {
	path := f.Path()
	if path == "" {
		return encryptedVaultFile{}, false, fmt.Errorf("%w: encrypted file vault path is empty", ErrUnavailable)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return encryptedVaultFile{}, false, nil
		}
		return encryptedVaultFile{}, false, fmt.Errorf("read encrypted vault file %q: %w", path, err)
	}

	var vaultFile encryptedVaultFile
	if err := json.Unmarshal(data, &vaultFile); err != nil {
		return encryptedVaultFile{}, false, fmt.Errorf("parse encrypted vault file %q: %w", path, err)
	}
	if vaultFile.Version != encryptedVaultVersion {
		return encryptedVaultFile{}, false, fmt.Errorf("unsupported encrypted vault file version %d", vaultFile.Version)
	}
	if err := validateKDFHeader(vaultFile.KDF); err != nil {
		return encryptedVaultFile{}, false, fmt.Errorf("invalid encrypted vault KDF metadata: %w", err)
	}
	if vaultFile.Entries == nil {
		vaultFile.Entries = make(map[string]crypto.Envelope)
	}
	return vaultFile, true, nil
}

func (f *FileBackend) saveVaultFile(vaultFile encryptedVaultFile) error {
	path := f.Path()
	if path == "" {
		return fmt.Errorf("%w: encrypted file vault path is empty", ErrUnavailable)
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create vault directory %q: %w", directory, err)
	}

	encoded, err := json.MarshalIndent(vaultFile, "", "  ")
	if err != nil {
		return fmt.Errorf("encode encrypted vault file: %w", err)
	}
	encoded = append(encoded, '\n')
	return writeVaultFileAtomic(path, encoded, 0o600)
}

func (f *FileBackend) createKeyForNewVault() ([]byte, encryptedVaultKDF, error) {
	if strings.TrimSpace(f.options.KeyFilePath) != "" {
		key, err := readVaultKeyFile(f.options.KeyFilePath)
		if err != nil {
			return nil, encryptedVaultKDF{}, err
		}
		return key, encryptedVaultKDF{Algorithm: kdfAlgorithmKeyFile}, nil
	}

	passphrase, err := f.resolvePassphrase(true)
	if err != nil {
		return nil, encryptedVaultKDF{}, err
	}
	defer clear(passphrase)

	salt := make([]byte, vaultArgon2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, encryptedVaultKDF{}, fmt.Errorf("generate vault KDF salt: %w", err)
	}

	memoryKiB := f.options.Argon2MemoryKiB
	if memoryKiB == 0 {
		memoryKiB = defaultVaultArgon2MemoryKiB
	}
	timeCost := f.options.Argon2Time
	if timeCost == 0 {
		timeCost = defaultVaultArgon2Time
	}
	threads := f.options.Argon2Threads
	if threads == 0 {
		threads = defaultVaultArgon2Threads
	}

	kdf := encryptedVaultKDF{
		Algorithm: kdfAlgorithmArgon2id,
		Salt:      base64.StdEncoding.EncodeToString(salt),
		MemoryKiB: memoryKiB,
		Time:      timeCost,
		Threads:   threads,
	}
	if err := validateKDFHeader(kdf); err != nil {
		return nil, encryptedVaultKDF{}, err
	}
	key := argon2.IDKey(passphrase, salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, crypto.KeySize)
	return key, kdf, nil
}

func (f *FileBackend) deriveKeyForExistingVault(kdf encryptedVaultKDF) ([]byte, error) {
	switch kdf.Algorithm {
	case kdfAlgorithmKeyFile:
		if strings.TrimSpace(f.options.KeyFilePath) == "" {
			return nil, fmt.Errorf("%w: encrypted vault %q uses keyfile encryption; set BOVEDA_VAULT_KEY_FILE", ErrLocked, f.Path())
		}
		return readVaultKeyFile(f.options.KeyFilePath)

	case kdfAlgorithmArgon2id:
		passphrase, err := f.resolvePassphrase(false)
		if err != nil {
			return nil, err
		}
		defer clear(passphrase)

		salt, err := base64.StdEncoding.DecodeString(kdf.Salt)
		if err != nil {
			return nil, fmt.Errorf("decode vault KDF salt: %w", err)
		}
		return argon2.IDKey(passphrase, salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, crypto.KeySize), nil

	default:
		return nil, fmt.Errorf("unsupported encrypted vault KDF algorithm %q", kdf.Algorithm)
	}
}

func (f *FileBackend) resolvePassphrase(confirm bool) ([]byte, error) {
	if strings.TrimSpace(f.options.PassphraseFilePath) != "" {
		return readVaultPassphraseFile(f.options.PassphraseFilePath)
	}
	if f.options.Passphrase != "" {
		return []byte(f.options.Passphrase), nil
	}
	if f.options.Prompt != nil {
		passphrase, err := f.options.Prompt(confirm)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrLocked, err)
		}
		if passphrase == "" {
			return nil, fmt.Errorf("%w: vault passphrase cannot be empty", ErrLocked)
		}
		return []byte(passphrase), nil
	}
	if canPromptInteractive(f.options.Stdin) {
		passphrase, err := promptInteractivePassphrase(f.options.Stdin, f.options.Stderr, confirm)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrLocked, err)
		}
		if passphrase == "" {
			return nil, fmt.Errorf("%w: vault passphrase cannot be empty", ErrLocked)
		}
		return []byte(passphrase), nil
	}
	return nil, fmt.Errorf(
		"%w: encrypted file vault requires a passphrase or key: set BOVEDA_VAULT_PASSPHRASE, BOVEDA_VAULT_PASSPHRASE_FILE, or BOVEDA_VAULT_KEY_FILE (or run in an interactive terminal)",
		ErrLocked,
	)
}

func validateKDFHeader(kdf encryptedVaultKDF) error {
	switch kdf.Algorithm {
	case kdfAlgorithmKeyFile:
		return nil
	case kdfAlgorithmArgon2id:
		salt, err := base64.StdEncoding.DecodeString(kdf.Salt)
		if err != nil || len(salt) < vaultArgon2SaltBytes {
			return fmt.Errorf("argon2id salt must be at least %d bytes", vaultArgon2SaltBytes)
		}
		if kdf.MemoryKiB < minVaultArgon2MemoryKiB || kdf.MemoryKiB > maxVaultArgon2MemoryKiB {
			return fmt.Errorf("argon2id memory %d KiB outside allowed range [%d, %d]", kdf.MemoryKiB, minVaultArgon2MemoryKiB, maxVaultArgon2MemoryKiB)
		}
		if kdf.Time == 0 || kdf.Time > maxVaultArgon2Time {
			return fmt.Errorf("argon2id time cost %d outside allowed range [1, %d]", kdf.Time, maxVaultArgon2Time)
		}
		if kdf.Threads == 0 || kdf.Threads > maxVaultArgon2Threads {
			return fmt.Errorf("argon2id threads %d outside allowed range [1, %d]", kdf.Threads, maxVaultArgon2Threads)
		}
		return nil
	default:
		return fmt.Errorf("unsupported KDF algorithm %q", kdf.Algorithm)
	}
}

const verifierAADTarget = "verifier"

func entryAADTarget(account string) string {
	return "entry:" + account
}

func buildVaultAAD(version int, kdf encryptedVaultKDF, target string) []byte {
	return fmt.Appendf(
		nil,
		"boveda-cli-vault\x00v=%d\x00kdf=%s\x00salt=%s\x00m=%d\x00t=%d\x00p=%d\x00target=%s",
		version,
		kdf.Algorithm,
		kdf.Salt,
		kdf.MemoryKiB,
		kdf.Time,
		kdf.Threads,
		target,
	)
}

func sealVaultEnvelope(key []byte, version int, kdf encryptedVaultKDF, target string, plaintext []byte) (crypto.Envelope, error) {
	aad := buildVaultAAD(version, kdf, target)
	blob, err := crypto.Seal(key, vaultKeyID, aad, plaintext)
	if err != nil {
		return crypto.Envelope{}, err
	}
	var envelope crypto.Envelope
	if err := json.Unmarshal(blob, &envelope); err != nil {
		return crypto.Envelope{}, fmt.Errorf("decode sealed envelope: %w", err)
	}
	return envelope, nil
}

func openVaultEnvelope(key []byte, version int, kdf encryptedVaultKDF, target string, envelope crypto.Envelope) ([]byte, error) {
	blob, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("encode envelope: %w", err)
	}
	aad := buildVaultAAD(version, kdf, target)
	plaintext, _, err := crypto.Open(key, aad, blob)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

func verifyVaultKey(key []byte, vaultFile encryptedVaultFile) error {
	plaintext, err := openVaultEnvelope(key, vaultFile.Version, vaultFile.KDF, verifierAADTarget, vaultFile.Verifier)
	if err != nil {
		return fmt.Errorf("%w: unable to unlock encrypted file vault (wrong passphrase or keyfile, or file tampered)", ErrLocked)
	}
	defer clear(plaintext)
	if string(plaintext) != vaultVerifierMarker {
		return fmt.Errorf("%w: encrypted file vault verifier mismatch", ErrLocked)
	}
	return nil
}

func checkPrivateFilePermissions(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("secret file %q has insecure permissions %04o (must not be group- or world-accessible; run chmod 0600)", path, perm)
	}
	return nil
}

func readVaultKeyFile(path string) ([]byte, error) {
	trimmedPath := strings.TrimSpace(path)
	if err := checkPrivateFilePermissions(trimmedPath); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLocked, err)
	}
	raw, err := os.ReadFile(trimmedPath)
	if err != nil {
		return nil, fmt.Errorf("%w: read vault keyfile %q: %v", ErrLocked, trimmedPath, err)
	}
	defer clear(raw)
	return decodeVaultKey(strings.TrimSpace(string(raw)))
}

func decodeVaultKey(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, fmt.Errorf("%w: vault keyfile is empty", ErrLocked)
	}
	if len(encoded) == crypto.KeySize*2 {
		if decoded, err := hex.DecodeString(encoded); err == nil && len(decoded) == crypto.KeySize {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := enc.DecodeString(encoded); err == nil && len(decoded) == crypto.KeySize {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("%w: vault keyfile must contain a 32-byte key encoded as 64 hex characters or base64", ErrLocked)
}

func readVaultPassphraseFile(path string) ([]byte, error) {
	trimmedPath := strings.TrimSpace(path)
	if err := checkPrivateFilePermissions(trimmedPath); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLocked, err)
	}
	raw, err := os.ReadFile(trimmedPath)
	if err != nil {
		return nil, fmt.Errorf("%w: read vault passphrase file %q: %v", ErrLocked, trimmedPath, err)
	}
	trimmed := strings.TrimRight(string(raw), "\r\n")
	clear(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: vault passphrase file %q is empty", ErrLocked, trimmedPath)
	}
	return []byte(trimmed), nil
}

func writeVaultFileAtomic(filePath string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(filePath)
	tempFile, err := os.CreateTemp(directory, ".boveda-vault-tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary vault file in %q: %w", directory, err)
	}
	tempPath := tempFile.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tempPath)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tempFile.Chmod(mode); err != nil {
			_ = tempFile.Close()
			return fmt.Errorf("set permissions on temporary vault file: %w", err)
		}
	}
	if _, err := tempFile.Write(data); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write temporary vault file: %w", err)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync temporary vault file: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temporary vault file: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tempPath, mode); err != nil {
			return fmt.Errorf("chmod temporary vault file: %w", err)
		}
	}
	if err := os.Rename(tempPath, filePath); err != nil {
		return fmt.Errorf("rename temporary vault file to %q: %w", filePath, err)
	}
	renamed = true
	return nil
}

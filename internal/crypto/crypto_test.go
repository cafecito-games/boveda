// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package crypto_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/cafecito-games/boveda/internal/crypto"
)

func TestGenerateKeyAndRandomToken(t *testing.T) {
	firstKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	secondKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey second call failed: %v", err)
	}

	if len(firstKey) != crypto.KeySize || len(secondKey) != crypto.KeySize {
		t.Fatalf("expected %d-byte keys, got %d and %d", crypto.KeySize, len(firstKey), len(secondKey))
	}
	if bytes.Equal(firstKey, secondKey) {
		t.Fatal("expected distinct random keys")
	}

	token, err := crypto.GenerateRandomToken("bvd_sec_", 24)
	if err != nil {
		t.Fatalf("GenerateRandomToken failed: %v", err)
	}
	if !strings.HasPrefix(token, "bvd_sec_") {
		t.Fatalf("expected token prefix bvd_sec_, got %q", token)
	}
	if strings.Contains(token, "=") {
		t.Fatalf("expected unpadded URL-safe token, got %q", token)
	}
	if len(token) <= len("bvd_sec_")+24 {
		t.Fatalf("unexpected token length %d", len(token))
	}

	if _, err := crypto.GenerateRandomToken("bvd_", 0); err == nil {
		t.Fatal("expected error for non-positive randomBytes")
	}
}

func TestEnvelopeSealOpenRoundTripAndSecurity(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	aad := []byte("secret:v1:uzirctl:prod:/deploy:GHCR_TOKEN")
	plaintext := []byte("  exact bytes\nwith trailing space \x00\xff")

	blob, err := crypto.Seal(key, "project-dek:uzirctl", aad, plaintext)
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	var envelope crypto.Envelope
	if err := json.Unmarshal(blob, &envelope); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if envelope.Version != crypto.EnvelopeVersion {
		t.Fatalf("expected envelope version %d, got %d", crypto.EnvelopeVersion, envelope.Version)
	}
	if envelope.KeyID != "project-dek:uzirctl" || envelope.Nonce == "" || envelope.Ciphertext == "" {
		t.Fatalf("unexpected envelope fields: %+v", envelope)
	}

	opened, keyID, err := crypto.Open(key, aad, blob)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if keyID != "project-dek:uzirctl" {
		t.Fatalf("expected keyID project-dek:uzirctl, got %q", keyID)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("plaintext mismatch: got %x want %x", opened, plaintext)
	}

	secondBlob, err := crypto.Seal(key, "project-dek:uzirctl", aad, plaintext)
	if err != nil {
		t.Fatalf("second Seal failed: %v", err)
	}
	if bytes.Equal(blob, secondBlob) {
		t.Fatal("expected fresh nonce per Seal call")
	}

	emptyBlob, err := crypto.Seal(key, "k1", aad, []byte{})
	if err != nil {
		t.Fatalf("Seal empty plaintext failed: %v", err)
	}
	openedEmpty, _, err := crypto.Open(key, aad, emptyBlob)
	if err != nil {
		t.Fatalf("Open empty plaintext failed: %v", err)
	}
	if len(openedEmpty) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes", len(openedEmpty))
	}

	if _, _, err := crypto.Open(key, []byte("secret:v1:uzirctl:dev:/deploy:GHCR_TOKEN"), blob); err == nil {
		t.Fatal("expected AAD mismatch to fail decryption")
	}

	otherKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	if _, _, err := crypto.Open(otherKey, aad, blob); err == nil {
		t.Fatal("expected wrong key to fail decryption")
	}

	tampered := envelope
	tampered.Ciphertext = "AAAA" + tampered.Ciphertext[4:]
	tamperedBlob, err := json.Marshal(tampered)
	if err != nil {
		t.Fatalf("marshal tampered envelope: %v", err)
	}
	if _, _, err := crypto.Open(key, aad, tamperedBlob); err == nil {
		t.Fatal("expected tampered ciphertext to fail decryption")
	}

	badVersion := envelope
	badVersion.Version = 99
	badVersionBlob, err := json.Marshal(badVersion)
	if err != nil {
		t.Fatalf("marshal bad version envelope: %v", err)
	}
	if _, _, err := crypto.Open(key, aad, badVersionBlob); err == nil {
		t.Fatal("expected unsupported version to fail")
	}

	if _, err := crypto.Seal([]byte("short"), "k", aad, plaintext); err == nil {
		t.Fatal("expected Seal to reject short key")
	}
	if _, _, err := crypto.Open([]byte("short"), aad, blob); err == nil {
		t.Fatal("expected Open to reject short key")
	}
}

func TestKeyringLifecycleAndRotation(t *testing.T) {
	kek, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	keyring, err := crypto.NewKeyring(kek, "kek-2026-01")
	if err != nil {
		t.Fatalf("NewKeyring failed: %v", err)
	}
	if keyring.ActiveKEKID() != "kek-2026-01" {
		t.Fatalf("unexpected ActiveKEKID: %q", keyring.ActiveKEKID())
	}

	originalKEKCopy := bytes.Clone(kek)
	kek[0] ^= 0xff

	privateKey, publicKey, signingKeyID := keyring.SigningKeys()
	if len(privateKey) != ed25519.PrivateKeySize || len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("unexpected signing key sizes: priv=%d pub=%d", len(privateKey), len(publicKey))
	}
	if !strings.HasPrefix(signingKeyID, "sig_") {
		t.Fatalf("unexpected signing key ID: %q", signingKeyID)
	}
	signature := ed25519.Sign(privateKey, []byte("token-payload"))
	if !ed25519.Verify(publicKey, []byte("token-payload"), signature) {
		t.Fatal("ed25519 signature verification failed")
	}

	vaultBlob, err := keyring.SealVaultObject("identity:v1:admin", []byte(`{"id":"admin"}`))
	if err != nil {
		t.Fatalf("SealVaultObject failed: %v", err)
	}
	vaultPlaintext, err := keyring.OpenVaultObject("identity:v1:admin", vaultBlob)
	if err != nil {
		t.Fatalf("OpenVaultObject failed: %v", err)
	}
	if !bytes.Equal(vaultPlaintext, []byte(`{"id":"admin"}`)) {
		t.Fatalf("vault object mismatch: %q", vaultPlaintext)
	}

	if _, err := keyring.ProjectDEK("uzirctl"); !errors.Is(err, crypto.ErrProjectDEKNotFound) {
		t.Fatalf("expected ErrProjectDEKNotFound, got %v", err)
	}

	dek, created, err := keyring.EnsureProjectDEK("uzirctl")
	if err != nil {
		t.Fatalf("EnsureProjectDEK failed: %v", err)
	}
	if !created || len(dek) != crypto.KeySize {
		t.Fatalf("expected created=true and 32-byte DEK, got created=%v len=%d", created, len(dek))
	}

	dekAgain, createdAgain, err := keyring.EnsureProjectDEK("uzirctl")
	if err != nil {
		t.Fatalf("second EnsureProjectDEK failed: %v", err)
	}
	if createdAgain || !bytes.Equal(dek, dekAgain) {
		t.Fatalf("expected idempotent EnsureProjectDEK")
	}

	projectBlob, err := keyring.SealProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", []byte("secret-value"))
	if err != nil {
		t.Fatalf("SealProjectObject failed: %v", err)
	}
	projectPlaintext, err := keyring.OpenProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", projectBlob)
	if err != nil {
		t.Fatalf("OpenProjectObject failed: %v", err)
	}
	if !bytes.Equal(projectPlaintext, []byte("secret-value")) {
		t.Fatalf("project plaintext mismatch: %q", projectPlaintext)
	}

	marshaled, err := keyring.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	restored, err := crypto.UnmarshalKeyring(originalKEKCopy, marshaled)
	if err != nil {
		t.Fatalf("UnmarshalKeyring failed: %v", err)
	}
	if restored.ActiveKEKID() != "kek-2026-01" || !bytes.Equal(keyring.VaultDEK(), restored.VaultDEK()) {
		t.Fatal("restored keyring mismatch")
	}

	restoredPlaintext, err := restored.OpenProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", projectBlob)
	if err != nil || !bytes.Equal(restoredPlaintext, []byte("secret-value")) {
		t.Fatalf("restored OpenProjectObject failed: %v", err)
	}

	newKEK, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	previousID, err := restored.Rekey(newKEK, "kek-2026-02")
	if err != nil {
		t.Fatalf("Rekey failed: %v", err)
	}
	if previousID != "kek-2026-01" || restored.ActiveKEKID() != "kek-2026-02" {
		t.Fatalf("unexpected KEK IDs after rekey: prev=%q active=%q", previousID, restored.ActiveKEKID())
	}

	rewrappedBlob, err := restored.Marshal()
	if err != nil {
		t.Fatalf("Marshal after Rekey failed: %v", err)
	}
	if _, err := crypto.UnmarshalKeyring(originalKEKCopy, rewrappedBlob); err == nil {
		t.Fatal("expected old KEK to fail unmarshaling rekeyed blob")
	}

	reopened, err := crypto.UnmarshalKeyring(newKEK, rewrappedBlob)
	if err != nil {
		t.Fatalf("UnmarshalKeyring with new KEK failed: %v", err)
	}
	if reopened.ActiveKEKID() != "kek-2026-02" {
		t.Fatalf("unexpected reopened KEK ID: %q", reopened.ActiveKEKID())
	}

	oldVaultDEK := reopened.VaultDEK()
	oldProjectDEK, err := reopened.ProjectDEK("uzirctl")
	if err != nil {
		t.Fatalf("ProjectDEK failed: %v", err)
	}

	if err := reopened.RotateProjectAndVaultDEKs(); err != nil {
		t.Fatalf("RotateProjectAndVaultDEKs failed: %v", err)
	}
	if bytes.Equal(oldVaultDEK, reopened.VaultDEK()) {
		t.Fatal("expected VaultDEK to change after rotation")
	}
	newProjectDEK, err := reopened.ProjectDEK("uzirctl")
	if err != nil {
		t.Fatalf("ProjectDEK after rotation failed: %v", err)
	}
	if bytes.Equal(oldProjectDEK, newProjectDEK) {
		t.Fatal("expected project DEK to change after rotation")
	}
	if _, err := reopened.OpenProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", projectBlob); err == nil {
		t.Fatal("expected old ciphertext to fail opening with rotated DEK")
	}

	if !reopened.DeleteProjectDEK("uzirctl") {
		t.Fatal("expected DeleteProjectDEK to return true")
	}
	if reopened.DeleteProjectDEK("uzirctl") {
		t.Fatal("expected second DeleteProjectDEK to return false")
	}
}

func TestKeyringConcurrentAccess(t *testing.T) {
	kek, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	keyring, err := crypto.NewKeyring(kek, "kek-concurrent")
	if err != nil {
		t.Fatalf("NewKeyring failed: %v", err)
	}

	var waitGroup sync.WaitGroup
	for worker := range 8 {
		waitGroup.Add(1)
		go func(workerID int) {
			defer waitGroup.Done()
			project := "proj-shared"
			if workerID%2 == 1 {
				project = "proj-odd"
			}
			if _, _, ensureErr := keyring.EnsureProjectDEK(project); ensureErr != nil {
				t.Errorf("EnsureProjectDEK: %v", ensureErr)
				return
			}
			blob, sealErr := keyring.SealProjectObject(project, "aad", []byte("payload"))
			if sealErr != nil {
				t.Errorf("SealProjectObject: %v", sealErr)
				return
			}
			opened, openErr := keyring.OpenProjectObject(project, "aad", blob)
			if openErr != nil {
				t.Errorf("OpenProjectObject: %v", openErr)
				return
			}
			if !bytes.Equal(opened, []byte("payload")) {
				t.Errorf("unexpected payload %q", opened)
			}
			if _, marshalErr := keyring.Marshal(); marshalErr != nil {
				t.Errorf("Marshal: %v", marshalErr)
			}
		}(worker)
	}
	waitGroup.Wait()
}

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := crypto.HashSecret("bvd_sec_my-super-secret")
	if err != nil {
		t.Fatalf("HashSecret failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=1,p=4$") {
		t.Fatalf("unexpected hash prefix: %q", hash)
	}

	secondHash, err := crypto.HashSecret("bvd_sec_my-super-secret")
	if err != nil {
		t.Fatalf("second HashSecret failed: %v", err)
	}
	if hash == secondHash {
		t.Fatal("expected unique salts to produce distinct hashes")
	}

	matched, err := crypto.VerifySecret("bvd_sec_my-super-secret", hash)
	if err != nil || !matched {
		t.Fatalf("expected valid secret to verify: matched=%v err=%v", matched, err)
	}

	matched, err = crypto.VerifySecret("bvd_sec_wrong-secret", hash)
	if err != nil || matched {
		t.Fatalf("expected wrong secret to fail without error: matched=%v err=%v", matched, err)
	}

	malformedHashes := []string{
		"",
		"not-a-hash",
		"$argon2i$v=19$m=65536,t=1,p=4$c2FsdA$aGFzaA",
		"$argon2id$v=99$m=65536,t=1,p=4$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=1$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=0,t=1,p=4$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=1,p=300$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=1,p=4$!!!$aGFzaA",
		"$argon2id$v=19$m=65536,t=1,p=4$c2FsdA$!!!",
	}
	for _, bad := range malformedHashes {
		ok, verifyErr := crypto.VerifySecret("anything", bad)
		if ok || verifyErr == nil {
			t.Errorf("malformed hash %q should fail with error, got ok=%v err=%v", bad, ok, verifyErr)
		}
	}
}

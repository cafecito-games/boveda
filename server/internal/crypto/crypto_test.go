// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package crypto_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/crypto"
)

func TestGenerateKeyAndRandomToken(t *testing.T) {
	firstKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	secondKey, err := crypto.GenerateKey()
	require.NoError(t, err)

	assert.Len(t, firstKey, crypto.KeySize)
	assert.Len(t, secondKey, crypto.KeySize)
	assert.NotEqual(t, firstKey, secondKey, "expected distinct random keys")

	token, err := crypto.GenerateRandomToken("bvd_sec_", 24)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(token, "bvd_sec_"), "expected token prefix bvd_sec_, got %q", token)
	assert.NotContains(t, token, "=", "expected unpadded URL-safe token")
	assert.Greater(t, len(token), len("bvd_sec_")+24)

	_, err = crypto.GenerateRandomToken("bvd_", 0)
	require.Error(t, err, "expected error for non-positive randomBytes")
}

func TestEnvelopeSealOpenRoundTripAndSecurity(t *testing.T) {
	key, err := crypto.GenerateKey()
	require.NoError(t, err)

	aad := []byte("secret:v1:uzirctl:prod:/deploy:GHCR_TOKEN")
	plaintext := []byte("  exact bytes\nwith trailing space \x00\xff")

	blob, err := crypto.Seal(key, "project-dek:uzirctl", aad, plaintext)
	require.NoError(t, err)

	var envelope crypto.Envelope
	require.NoError(t, json.Unmarshal(blob, &envelope))
	assert.Equal(t, crypto.EnvelopeVersion, envelope.Version)
	assert.Equal(t, "project-dek:uzirctl", envelope.KeyID)
	assert.NotEmpty(t, envelope.Nonce)
	require.GreaterOrEqual(t, len(envelope.Ciphertext), 4)

	opened, keyID, err := crypto.Open(key, aad, blob)
	require.NoError(t, err)
	assert.Equal(t, "project-dek:uzirctl", keyID)
	assert.Equal(t, plaintext, opened)

	secondBlob, err := crypto.Seal(key, "project-dek:uzirctl", aad, plaintext)
	require.NoError(t, err)
	assert.NotEqual(t, blob, secondBlob, "expected fresh nonce per Seal call")

	emptyBlob, err := crypto.Seal(key, "k1", aad, []byte{})
	require.NoError(t, err)
	openedEmpty, _, err := crypto.Open(key, aad, emptyBlob)
	require.NoError(t, err)
	assert.Empty(t, openedEmpty)

	_, _, err = crypto.Open(key, []byte("secret:v1:uzirctl:dev:/deploy:GHCR_TOKEN"), blob)
	require.Error(t, err, "expected AAD mismatch to fail decryption")

	otherKey, err := crypto.GenerateKey()
	require.NoError(t, err)
	_, _, err = crypto.Open(otherKey, aad, blob)
	require.Error(t, err, "expected wrong key to fail decryption")

	tampered := envelope
	tamperedPrefix := "AAAA"
	if strings.HasPrefix(tampered.Ciphertext, tamperedPrefix) {
		tamperedPrefix = "BBBB"
	}
	tampered.Ciphertext = tamperedPrefix + tampered.Ciphertext[4:]
	require.NotEqual(t, envelope.Ciphertext, tampered.Ciphertext)
	tamperedBlob, err := json.Marshal(tampered)
	require.NoError(t, err)
	_, _, err = crypto.Open(key, aad, tamperedBlob)
	require.Error(t, err, "expected tampered ciphertext to fail decryption")

	badVersion := envelope
	badVersion.Version = 99
	badVersionBlob, err := json.Marshal(badVersion)
	require.NoError(t, err)
	_, _, err = crypto.Open(key, aad, badVersionBlob)
	require.Error(t, err, "expected unsupported version to fail")

	_, err = crypto.Seal([]byte("short"), "k", aad, plaintext)
	require.Error(t, err, "expected Seal to reject short key")
	_, _, err = crypto.Open([]byte("short"), aad, blob)
	require.Error(t, err, "expected Open to reject short key")
}

func TestKeyringLifecycleAndRotation(t *testing.T) {
	kek, err := crypto.GenerateKey()
	require.NoError(t, err)

	keyring, err := crypto.NewKeyring(kek, "kek-2026-01")
	require.NoError(t, err)
	assert.Equal(t, "kek-2026-01", keyring.ActiveKEKID())

	originalKEKCopy := bytes.Clone(kek)
	kek[0] ^= 0xff

	privateKey, publicKey, signingKeyID := keyring.SigningKeys()
	assert.Len(t, privateKey, ed25519.PrivateKeySize)
	assert.Len(t, publicKey, ed25519.PublicKeySize)
	assert.True(t, strings.HasPrefix(signingKeyID, "sig_"), "unexpected signing key ID: %q", signingKeyID)
	signature := ed25519.Sign(privateKey, []byte("token-payload"))
	assert.True(t, ed25519.Verify(publicKey, []byte("token-payload"), signature), "ed25519 signature verification failed")

	vaultInput := []byte(`{"id":"admin"}`)
	vaultBlob, err := keyring.SealVaultObject("identity:v1:admin", vaultInput)
	require.NoError(t, err)
	vaultPlaintext, err := keyring.OpenVaultObject("identity:v1:admin", vaultBlob)
	require.NoError(t, err)
	assert.Equal(t, vaultInput, vaultPlaintext)

	_, err = keyring.ProjectDEK("uzirctl")
	require.ErrorIs(t, err, crypto.ErrProjectDEKNotFound)

	dek, created, err := keyring.EnsureProjectDEK("uzirctl")
	require.NoError(t, err)
	assert.True(t, created)
	assert.Len(t, dek, crypto.KeySize)

	dekAgain, createdAgain, err := keyring.EnsureProjectDEK("uzirctl")
	require.NoError(t, err)
	assert.False(t, createdAgain)
	assert.Equal(t, dek, dekAgain)

	projectPlaintext := []byte("secret-value")
	projectBlob, err := keyring.SealProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", projectPlaintext)
	require.NoError(t, err)
	openedPlaintext, err := keyring.OpenProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", projectBlob)
	require.NoError(t, err)
	assert.Equal(t, projectPlaintext, openedPlaintext)

	marshaled, err := keyring.Marshal()
	require.NoError(t, err)

	restored, err := crypto.UnmarshalKeyring(originalKEKCopy, marshaled)
	require.NoError(t, err)
	assert.Equal(t, "kek-2026-01", restored.ActiveKEKID())
	assert.Equal(t, keyring.VaultDEK(), restored.VaultDEK())

	restoredPlaintext, err := restored.OpenProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", projectBlob)
	require.NoError(t, err)
	assert.Equal(t, []byte("secret-value"), restoredPlaintext)

	newKEK, err := crypto.GenerateKey()
	require.NoError(t, err)
	previousID, err := restored.Rekey(newKEK, "kek-2026-02")
	require.NoError(t, err)
	assert.Equal(t, "kek-2026-01", previousID)
	assert.Equal(t, "kek-2026-02", restored.ActiveKEKID())

	rewrappedBlob, err := restored.Marshal()
	require.NoError(t, err)
	_, err = crypto.UnmarshalKeyring(originalKEKCopy, rewrappedBlob)
	require.Error(t, err, "expected old KEK to fail unmarshaling rekeyed blob")

	reopened, err := crypto.UnmarshalKeyring(newKEK, rewrappedBlob)
	require.NoError(t, err)
	assert.Equal(t, "kek-2026-02", reopened.ActiveKEKID())

	oldVaultDEK := reopened.VaultDEK()
	oldProjectDEK, err := reopened.ProjectDEK("uzirctl")
	require.NoError(t, err)

	require.NoError(t, reopened.RotateProjectAndVaultDEKs())
	assert.NotEqual(t, oldVaultDEK, reopened.VaultDEK(), "expected VaultDEK to change after rotation")

	newProjectDEK, err := reopened.ProjectDEK("uzirctl")
	require.NoError(t, err)
	assert.NotEqual(t, oldProjectDEK, newProjectDEK, "expected project DEK to change after rotation")

	// Rotation retains the superseded generation, so an object not yet re-encrypted
	// still opens. This is what lets an interrupted rewrap be resumed instead of
	// leaving objects the persisted keyring cannot decrypt.
	plaintext, err := reopened.OpenProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", projectBlob)
	require.NoError(t, err, "expected the retained generation to open pre-rotation ciphertext")
	assert.Equal(t, projectPlaintext, plaintext)
	assert.Equal(t, 2, reopened.RetiredGenerationCount(), "one vault DEK and one project DEK generation")

	// Retention survives a persist/reopen cycle, so a restart mid-rewrap still reads.
	retainedBlob, err := reopened.Marshal()
	require.NoError(t, err)
	reopenedAgain, err := crypto.UnmarshalKeyring(newKEK, retainedBlob)
	require.NoError(t, err)
	plaintext, err = reopenedAgain.OpenProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", projectBlob)
	require.NoError(t, err)
	assert.Equal(t, projectPlaintext, plaintext)

	// Once every object has been re-encrypted, the superseded keys are dropped and the
	// old ciphertext is no longer readable.
	assert.True(t, reopenedAgain.DropRetiredDEKs())
	assert.False(t, reopenedAgain.DropRetiredDEKs())
	assert.Equal(t, 0, reopenedAgain.RetiredGenerationCount())
	_, err = reopenedAgain.OpenProjectObject("uzirctl", "secret:v1:uzirctl:prod:/:KEY", projectBlob)
	require.Error(t, err, "expected old ciphertext to fail once retained generations are dropped")

	assert.True(t, reopened.DeleteProjectDEK("uzirctl"))
	assert.False(t, reopened.DeleteProjectDEK("uzirctl"))
}

func TestKeyringConcurrentAccess(t *testing.T) {
	kek, err := crypto.GenerateKey()
	require.NoError(t, err)

	keyring, err := crypto.NewKeyring(kek, "kek-concurrent")
	require.NoError(t, err)

	var waitGroup sync.WaitGroup
	for worker := range 8 {
		waitGroup.Add(1)
		go func(workerID int) {
			defer waitGroup.Done()
			project := "proj-shared"
			if workerID%2 == 1 {
				project = "proj-odd"
			}
			_, _, ensureErr := keyring.EnsureProjectDEK(project)
			if !assert.NoError(t, ensureErr) {
				return
			}
			blob, sealErr := keyring.SealProjectObject(project, "aad", []byte("payload"))
			if !assert.NoError(t, sealErr) {
				return
			}
			opened, openErr := keyring.OpenProjectObject(project, "aad", blob)
			if !assert.NoError(t, openErr) {
				return
			}
			assert.Equal(t, []byte("payload"), opened)
			_, marshalErr := keyring.Marshal()
			assert.NoError(t, marshalErr)
		}(worker)
	}
	waitGroup.Wait()
}

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := crypto.HashSecret("bvd_sec_my-super-secret")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=1,p=4$"), "unexpected hash prefix: %q", hash)

	secondHash, err := crypto.HashSecret("bvd_sec_my-super-secret")
	require.NoError(t, err)
	assert.NotEqual(t, hash, secondHash, "expected unique salts to produce distinct hashes")

	matched, err := crypto.VerifySecret("bvd_sec_my-super-secret", hash)
	require.NoError(t, err)
	assert.True(t, matched)

	matched, err = crypto.VerifySecret("bvd_sec_wrong-secret", hash)
	require.NoError(t, err)
	assert.False(t, matched)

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
		// An encoded memory cost beyond the allocation ceiling must be refused rather
		// than honored, so one verification cannot request gigabytes of memory.
		"$argon2id$v=19$m=4194304,t=1,p=4$c2FsdA$aGFzaA",
	}
	for _, bad := range malformedHashes {
		ok, verifyErr := crypto.VerifySecret("anything", bad)
		assert.False(t, ok, "malformed hash %q should not match", bad)
		assert.Error(t, verifyErr, "malformed hash %q should fail with error", bad)
	}
}

func TestPasswordVerificationConcurrencyIsBounded(t *testing.T) {
	hash, err := crypto.HashSecret("bvd_sec_bounded")
	require.NoError(t, err)

	concurrencyLimit := crypto.Argon2Concurrency()
	require.Positive(t, concurrencyLimit, "a concurrency ceiling must exist")
	require.LessOrEqual(t, concurrencyLimit, 8, "the ceiling must stay small enough to bound memory")

	// Hold every slot, so any further derivation has to wait for one to free up.
	for slot := range concurrencyLimit {
		require.NoError(t, crypto.AcquireArgon2SlotForTest(context.Background()), "acquire slot %d", slot)
	}
	defer func() {
		for range concurrencyLimit {
			crypto.ReleaseArgon2SlotForTest()
		}
	}()

	// With the ceiling reached, verification waits instead of allocating another
	// Argon2id block, and gives up with the caller's context.
	timedCtx, cancelTimed := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelTimed()
	_, err = crypto.VerifySecretContext(timedCtx, "bvd_sec_bounded", hash)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = crypto.VerifySecretContext(cancelledCtx, "bvd_sec_bounded", hash)
	require.ErrorIs(t, err, context.Canceled)

	_, err = crypto.HashSecretContext(cancelledCtx, "bvd_sec_bounded")
	require.ErrorIs(t, err, context.Canceled)

	// Releasing one slot lets a waiting verification through again.
	crypto.ReleaseArgon2SlotForTest()
	matched, err := crypto.VerifySecretContext(context.Background(), "bvd_sec_bounded", hash)
	require.NoError(t, err)
	assert.True(t, matched)
	require.NoError(t, crypto.AcquireArgon2SlotForTest(context.Background()))
}

func TestRetentionNeverDiscardsAKeyToStayWithinItsBound(t *testing.T) {
	t.Parallel()

	kek, err := crypto.GenerateKey()
	require.NoError(t, err)

	keyring, err := crypto.NewKeyring(kek, "kek-initial")
	require.NoError(t, err)
	_, _, err = keyring.EnsureProjectDEK("alpha")
	require.NoError(t, err)

	const aad = "vault/projects/alpha/meta.enc"
	generations := make([][]byte, 0, crypto.MaxRetainedDEKGenerationsForTest+1)

	sealed, err := keyring.SealProjectObject("alpha", aad, []byte("generation-0"))
	require.NoError(t, err)
	generations = append(generations, sealed)

	// Rotate until retention is exhausted. Every generation sealed along the way must
	// stay readable: a rotation that discarded a key would brick objects still in the
	// store under it.
	for rotation := 1; ; rotation++ {
		if err := keyring.RotateProjectAndVaultDEKs(); err != nil {
			require.ErrorIs(t, err, crypto.ErrRetentionExhausted,
				"rotation must fail closed rather than discard a key")
			break
		}
		require.LessOrEqual(t, rotation, crypto.MaxRetainedDEKGenerationsForTest+1, "rotation never failed closed")

		blob, sealErr := keyring.SealProjectObject("alpha", aad, fmt.Appendf(nil, "generation-%d", rotation))
		require.NoError(t, sealErr)
		generations = append(generations, blob)

		for index, retained := range generations {
			opened, openErr := keyring.OpenProjectObject("alpha", aad, retained)
			require.NoError(t, openErr, "generation %d became unreadable after rotation %d", index, rotation)
			assert.Equal(t, fmt.Sprintf("generation-%d", index), string(opened))
		}
	}

	// Completing the rewrap clears retention and unblocks rotation again.
	assert.True(t, keyring.DropRetiredDEKs())
	require.NoError(t, keyring.RotateProjectAndVaultDEKs())
}

func TestRetainDEKsFromCarriesTheOtherKeyringsRetainedGenerations(t *testing.T) {
	t.Parallel()

	kek, err := crypto.GenerateKey()
	require.NoError(t, err)

	live, err := crypto.NewKeyring(kek, "kek-initial")
	require.NoError(t, err)
	_, _, err = live.EnsureProjectDEK("alpha")
	require.NoError(t, err)

	const aad = "vault/projects/alpha/meta.enc"
	oldest, err := live.SealProjectObject("alpha", aad, []byte("oldest"))
	require.NoError(t, err)

	// The live keyring is mid-rotation: one generation active, one retained.
	require.NoError(t, live.RotateProjectAndVaultDEKs())
	require.Positive(t, live.RetiredGenerationCount())
	current, err := live.SealProjectObject("alpha", aad, []byte("current"))
	require.NoError(t, err)

	// A keyring adopted from a snapshot must take over both, or the objects the
	// interrupted rotation never reached become unreadable.
	snapshot, err := crypto.NewKeyring(kek, "kek-snapshot")
	require.NoError(t, err)
	_, _, err = snapshot.EnsureProjectDEK("alpha")
	require.NoError(t, err)
	require.NoError(t, snapshot.RetainDEKsFrom(live))

	opened, err := snapshot.OpenProjectObject("alpha", aad, oldest)
	require.NoError(t, err, "the generation the live keyring had retained was dropped")
	assert.Equal(t, "oldest", string(opened))

	opened, err = snapshot.OpenProjectObject("alpha", aad, current)
	require.NoError(t, err)
	assert.Equal(t, "current", string(opened))

	// Retention survives a round trip through the stored keyring.
	encoded, err := snapshot.Marshal()
	require.NoError(t, err)
	reloaded, err := crypto.UnmarshalKeyring(kek, encoded)
	require.NoError(t, err)
	opened, err = reloaded.OpenProjectObject("alpha", aad, oldest)
	require.NoError(t, err)
	assert.Equal(t, "oldest", string(opened))
}

func TestOpenProjectObjectUsesRetainedKeysWhenNoActiveDEKRemains(t *testing.T) {
	t.Parallel()

	kek, err := crypto.GenerateKey()
	require.NoError(t, err)

	live, err := crypto.NewKeyring(kek, "kek-initial")
	require.NoError(t, err)
	_, _, err = live.EnsureProjectDEK("alpha")
	require.NoError(t, err)

	const aad = "vault/projects/alpha/meta.enc"
	sealed, err := live.SealProjectObject("alpha", aad, []byte("orphaned-project"))
	require.NoError(t, err)

	// A snapshot that predates the project has no active DEK for it, so its objects
	// can only be opened through the retained generation.
	snapshot, err := crypto.NewKeyring(kek, "kek-snapshot")
	require.NoError(t, err)
	require.NoError(t, snapshot.RetainDEKsFrom(live))

	opened, err := snapshot.OpenProjectObject("alpha", aad, sealed)
	require.NoError(t, err, "a project with no active DEK must still try its retained keys")
	assert.Equal(t, "orphaned-project", string(opened))

	_, err = snapshot.OpenProjectObject("unknown", aad, sealed)
	require.ErrorIs(t, err, crypto.ErrProjectDEKNotFound)
}

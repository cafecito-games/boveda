// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// EnvelopeVersion is the current wire format version for encrypted envelopes.
const EnvelopeVersion = 1

const (
	// KeySize is the required byte length for XChaCha20-Poly1305 keys (KEK and DEK).
	KeySize = chacha20poly1305.KeySize
	// NonceSize is the required byte length for XChaCha20-Poly1305 nonces.
	NonceSize = chacha20poly1305.NonceSizeX
)

// Envelope is the self-describing encrypted object format written to storage.
type Envelope struct {
	Version    int    `json:"v"`
	KeyID      string `json:"kid"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ct"`
}

// GenerateKey generates a cryptographically secure 32-byte symmetric key.
func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate random key: %w", err)
	}
	return key, nil
}

// GenerateRandomToken generates a URL-safe random token with the given prefix.
func GenerateRandomToken(prefix string, randomBytes int) (string, error) {
	if randomBytes <= 0 {
		return "", errors.New("random byte length must be positive")
	}
	buffer := make([]byte, randomBytes)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(buffer), nil
}

// Seal encrypts plaintext with XChaCha20-Poly1305 bound to aad and returns a JSON-encoded Envelope.
func Seal(key []byte, keyID string, aad []byte, plaintext []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("invalid key length %d: expected %d bytes", len(key), KeySize)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("initialize XChaCha20-Poly1305 cipher: %w", err)
	}

	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := aead.Seal(nil, nonce, plaintext, aad)
	envelope := Envelope{
		Version:    EnvelopeVersion,
		KeyID:      keyID,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}

	encoded, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("encode envelope: %w", err)
	}
	return encoded, nil
}

// Open decrypts a JSON-encoded Envelope with XChaCha20-Poly1305 bound to aad and returns the plaintext and key ID.
func Open(key []byte, aad []byte, blob []byte) ([]byte, string, error) {
	if len(key) != KeySize {
		return nil, "", fmt.Errorf("invalid key length %d: expected %d bytes", len(key), KeySize)
	}

	var envelope Envelope
	if err := json.Unmarshal(blob, &envelope); err != nil {
		return nil, "", fmt.Errorf("decode envelope: %w", err)
	}
	if envelope.Version != EnvelopeVersion {
		return nil, "", fmt.Errorf("unsupported envelope version %d", envelope.Version)
	}

	nonce, err := base64.StdEncoding.DecodeString(envelope.Nonce)
	if err != nil {
		return nil, "", fmt.Errorf("decode envelope nonce: %w", err)
	}
	if len(nonce) != NonceSize {
		return nil, "", fmt.Errorf("invalid nonce length %d: expected %d bytes", len(nonce), NonceSize)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, "", fmt.Errorf("decode envelope ciphertext: %w", err)
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, "", fmt.Errorf("initialize XChaCha20-Poly1305 cipher: %w", err)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, "", fmt.Errorf("decrypt envelope: %w", err)
	}
	if plaintext == nil {
		plaintext = []byte{}
	}
	return plaintext, envelope.KeyID, nil
}

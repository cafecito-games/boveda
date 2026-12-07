// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argon2Time       uint32 = 1
	argon2Memory     uint32 = 64 * 1024
	argon2Threads    uint8  = 4
	argon2KeyLength  uint32 = 32
	argon2SaltLength        = 16
)

// HashSecret hashes a client secret with Argon2id and encodes parameters, salt, and hash in PHC format.
func HashSecret(plaintext string) (string, error) {
	salt := make([]byte, argon2SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate argon2id salt: %w", err)
	}

	derived := argon2.IDKey([]byte(plaintext), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argon2Memory,
		argon2Time,
		argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(derived),
	), nil
}

// VerifySecret verifies plaintext against an Argon2id PHC-encoded hash in constant time.
func VerifySecret(plaintext, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}

	versionString, ok := strings.CutPrefix(parts[2], "v=")
	if !ok {
		return false, errors.New("invalid argon2id version field")
	}
	version, err := strconv.Atoi(versionString)
	if err != nil || version != argon2.Version {
		return false, fmt.Errorf("unsupported argon2id version %q", parts[2])
	}

	memory, timeCost, threads, err := parseArgon2Parameters(parts[3])
	if err != nil {
		return false, err
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, errors.New("invalid argon2id salt encoding")
	}

	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) == 0 {
		return false, errors.New("invalid argon2id digest encoding")
	}

	computed := argon2.IDKey([]byte(plaintext), salt, timeCost, memory, threads, uint32(len(expectedHash)))
	matched := subtle.ConstantTimeCompare(computed, expectedHash) == 1
	return matched, nil
}

func parseArgon2Parameters(raw string) (uint32, uint32, uint8, error) {
	var (
		memory          uint32
		timeCost        uint32
		threads         uint8
		seenMemory      bool
		seenTime        bool
		seenParallelism bool
	)

	for segment := range strings.SplitSeq(raw, ",") {
		key, value, ok := strings.Cut(segment, "=")
		if !ok {
			return 0, 0, 0, fmt.Errorf("invalid argon2id parameter %q", segment)
		}
		parsed, err := strconv.ParseUint(value, 10, 32)
		if err != nil || parsed == 0 {
			return 0, 0, 0, fmt.Errorf("invalid argon2id parameter %q", segment)
		}
		switch key {
		case "m":
			memory = uint32(parsed)
			seenMemory = true
		case "t":
			timeCost = uint32(parsed)
			seenTime = true
		case "p":
			if parsed > 255 {
				return 0, 0, 0, fmt.Errorf("argon2id parallelism %d out of range", parsed)
			}
			threads = uint8(parsed)
			seenParallelism = true
		default:
			return 0, 0, 0, fmt.Errorf("unknown argon2id parameter %q", key)
		}
	}

	if !seenMemory || !seenTime || !seenParallelism {
		return 0, 0, 0, errors.New("incomplete argon2id parameters")
	}
	return memory, timeCost, threads, nil
}

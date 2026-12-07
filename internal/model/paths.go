// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	maxSlugLength       = 64
	maxSecretNameLength = 256
	maxFolderPathLength = 512
)

// ValidateSlug verifies that a project, environment, or identity slug is safe and URL-friendly.
func ValidateSlug(slug string) error {
	if slug == "" {
		return fmt.Errorf("%w: slug cannot be empty", ErrInvalidInput)
	}
	if len(slug) > maxSlugLength {
		return fmt.Errorf("%w: slug %q exceeds %d characters", ErrInvalidInput, slug, maxSlugLength)
	}
	for index, r := range slug {
		isLower := r >= 'a' && r <= 'z'
		isDigit := r >= '0' && r <= '9'
		isSep := r == '-' || r == '_'
		if index == 0 && !isLower && !isDigit {
			return fmt.Errorf("%w: slug %q must start with a lowercase letter or digit", ErrInvalidInput, slug)
		}
		if !isLower && !isDigit && !isSep {
			return fmt.Errorf("%w: slug %q contains invalid character %q (allowed: a-z, 0-9, -, _)", ErrInvalidInput, slug, r)
		}
	}
	return nil
}

// ValidateSecretName verifies that a secret key name is safe and unambiguous.
func ValidateSecretName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: secret name cannot be empty", ErrInvalidInput)
	}
	if len(name) > maxSecretNameLength {
		return fmt.Errorf("%w: secret name exceeds %d characters", ErrInvalidInput, maxSecretNameLength)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("%w: invalid secret name %q", ErrInvalidInput, name)
	}
	for _, r := range name {
		if r == '/' || r == '\\' || r == 0 || r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: secret name %q contains disallowed character", ErrInvalidInput, name)
		}
	}
	return nil
}

// NormalizeFolderPath canonicalizes a folder path into a POSIX-style absolute path without trailing slash (except "/").
func NormalizeFolderPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return "/", nil
	}
	if len(trimmed) > maxFolderPathLength {
		return "", fmt.Errorf("%w: folder path exceeds %d characters", ErrInvalidInput, maxFolderPathLength)
	}
	if strings.ContainsRune(trimmed, '\\') || strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("%w: folder path %q contains disallowed characters", ErrInvalidInput, raw)
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" {
		return "/", nil
	}
	segments := strings.Split(trimmed[1:], "/")
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("%w: folder path %q contains invalid segment %q", ErrInvalidInput, raw, segment)
		}
		for _, r := range segment {
			if r < 0x20 || r == 0x7f {
				return "", fmt.Errorf("%w: folder path %q contains control characters", ErrInvalidInput, raw)
			}
		}
	}
	return "/" + strings.Join(segments, "/"), nil
}

// ParentFolder returns the parent folder path of a normalized folder path.
func ParentFolder(normalized string) string {
	if normalized == "" || normalized == "/" {
		return "/"
	}
	idx := strings.LastIndex(normalized, "/")
	if idx <= 0 {
		return "/"
	}
	return normalized[:idx]
}

// AncestorFolders returns all folder paths from root "/" down to and including normalized.
func AncestorFolders(normalized string) []string {
	if normalized == "" || normalized == "/" {
		return []string{"/"}
	}
	segments := strings.Split(strings.TrimPrefix(normalized, "/"), "/")
	result := make([]string, 0, len(segments)+1)
	result = append(result, "/")
	var current strings.Builder
	for _, segment := range segments {
		if segment == "" {
			continue
		}
		current.WriteByte('/')
		current.WriteString(segment)
		result = append(result, current.String())
	}
	return result
}

// JoinSecretPath returns the canonical path used for policy matching (e.g. "/deploy/ghcr_token" or "/linode_token").
func JoinSecretPath(folderPath, secretName string) string {
	if folderPath == "" || folderPath == "/" {
		return "/" + secretName
	}
	return strings.TrimRight(folderPath, "/") + "/" + secretName
}

// SecretObjectKey computes the deterministic S3 object key for an encrypted secret record.
func SecretObjectKey(project, environment, folderPath, name string) string {
	sum := sha256.Sum256([]byte(folderPath + "\x00" + name))
	return fmt.Sprintf("vault/projects/%s/envs/%s/secrets/%s.enc", project, environment, hex.EncodeToString(sum[:]))
}

// ProjectMetaObjectKey returns the S3 object key for a project's metadata record.
func ProjectMetaObjectKey(project string) string {
	return fmt.Sprintf("vault/projects/%s/meta.enc", project)
}

// IdentityObjectKey returns the S3 object key for an identity record.
func IdentityObjectKey(identityID string) string {
	return fmt.Sprintf("vault/identities/%s.enc", identityID)
}

// KeyringObjectKey returns the S3 object key for the encrypted keyring.
const KeyringObjectKey = "vault/meta/keyring.enc"

// RevocationsObjectKey returns the S3 object key for explicit token revocations.
const RevocationsObjectKey = "vault/revocations/tokens.enc"

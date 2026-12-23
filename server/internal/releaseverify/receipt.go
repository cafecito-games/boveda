// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultReceiptFilename    = "verification-receipt.json"
	EvidenceKindCachedReceipt = "cached_verification_receipt"
)

// Receipt is the versioned local verification receipt written after independent
// signature, manifest, and provenance attestation verification succeeds.
// Receipts are cached local diagnostics evidence only and are never treated as
// a live trust root.
type Receipt struct {
	SchemaVersion       int       `json:"schema_version"`
	EvidenceKind        string    `json:"evidence_kind"`
	PolicySchemaVersion int       `json:"policy_schema_version"`
	Tool                string    `json:"tool"`
	BinaryName          string    `json:"binary_name"`
	BinaryPath          string    `json:"binary_path,omitempty"`
	BinarySHA256        string    `json:"binary_sha256"`
	ArchiveName         string    `json:"archive_name"`
	ArchiveSHA256       string    `json:"archive_sha256"`
	SBOMName            string    `json:"sbom_name"`
	SBOMSHA256          string    `json:"sbom_sha256"`
	ChecksumsSHA256     string    `json:"checksums_sha256"`
	OS                  string    `json:"os"`
	Arch                string    `json:"arch"`
	Repository          string    `json:"repository"`
	Workflow            string    `json:"workflow"`
	OIDCIssuer          string    `json:"oidc_issuer"`
	CertificateIdentity string    `json:"certificate_identity"`
	Tag                 string    `json:"tag"`
	ServerTag           string    `json:"server_tag"`
	Version             string    `json:"version"`
	Commit              string    `json:"commit"`
	VerifiedAt          time.Time `json:"verified_at"`
}

// ReceiptMatchStatus classifies a local binary comparison against a cached receipt.
type ReceiptMatchStatus string

const (
	ReceiptStatusCachedMatch ReceiptMatchStatus = "cached_match"
	ReceiptStatusMissing     ReceiptMatchStatus = "missing"
	ReceiptStatusInvalid     ReceiptMatchStatus = "invalid"
	ReceiptStatusMismatch    ReceiptMatchStatus = "digest_mismatch"
)

// ReceiptCheckResult reports the outcome of comparing a local binary against a
// verification receipt without claiming live attestation.
type ReceiptCheckResult struct {
	Status       ReceiptMatchStatus `json:"status"`
	ReceiptPath  string             `json:"receipt_path"`
	BinarySHA256 string             `json:"binary_sha256,omitempty"`
	Receipt      *Receipt           `json:"receipt,omitempty"`
	Reason       string             `json:"reason,omitempty"`
}

// DefaultReceiptPath returns the standard user config path for the verification receipt,
// matching Boveda's XDG/home config directory convention.
func DefaultReceiptPath() (string, error) {
	if xdgConfigHome := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdgConfigHome != "" {
		return filepath.Join(xdgConfigHome, "boveda", DefaultReceiptFilename), nil
	}
	homeDirectory, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	return filepath.Join(homeDirectory, ".config", "boveda", DefaultReceiptFilename), nil
}

// LoadReceipt reads and strictly decodes a verification receipt without following symlinks.
func LoadReceipt(path string) (Receipt, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Receipt{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Receipt{}, fmt.Errorf("receipt %q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return Receipt{}, fmt.Errorf("receipt %q must be a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Receipt{}, fmt.Errorf("read receipt %q: %w", path, err)
	}
	var receipt Receipt
	if err := decodeStrictJSON(data, &receipt); err != nil {
		return Receipt{}, fmt.Errorf("decode receipt %q: %w", path, err)
	}
	return receipt, nil
}

// ValidateReceipt enforces fail-closed validation of a receipt against the trusted policy.
func ValidateReceipt(receipt Receipt, policy Policy) error {
	if err := policy.Validate(); err != nil {
		return fmt.Errorf("invalid verifier policy: %w", err)
	}
	if receipt.SchemaVersion != policy.ReceiptSchemaVersion {
		return fmt.Errorf("unsupported receipt schema_version %d (expected %d)", receipt.SchemaVersion, policy.ReceiptSchemaVersion)
	}
	if receipt.PolicySchemaVersion != policy.SchemaVersion {
		return fmt.Errorf("unsupported receipt policy_schema_version %d (expected %d)", receipt.PolicySchemaVersion, policy.SchemaVersion)
	}
	if receipt.EvidenceKind != EvidenceKindCachedReceipt {
		return fmt.Errorf("unexpected receipt evidence_kind %q (expected %q)", receipt.EvidenceKind, EvidenceKindCachedReceipt)
	}
	if strings.TrimSpace(receipt.Tool) == "" {
		return errors.New("receipt tool must not be empty")
	}
	if receipt.Repository != policy.Repository {
		return fmt.Errorf("receipt repository %q does not match trusted repository %q", receipt.Repository, policy.Repository)
	}
	if receipt.Workflow != policy.ReleaseWorkflow {
		return fmt.Errorf("receipt workflow %q does not match trusted workflow %q", receipt.Workflow, policy.ReleaseWorkflow)
	}
	if receipt.OIDCIssuer != policy.OIDCIssuer {
		return fmt.Errorf("receipt oidc_issuer %q does not match trusted issuer %q", receipt.OIDCIssuer, policy.OIDCIssuer)
	}
	identityRegexp, err := policy.CompileCertificateIdentityRegexp()
	if err != nil {
		return fmt.Errorf("compile policy certificate identity regexp: %w", err)
	}
	if !identityRegexp.MatchString(receipt.CertificateIdentity) {
		return fmt.Errorf("receipt certificate_identity %q does not match trusted signer pattern", receipt.CertificateIdentity)
	}

	platform, err := policy.LookupPlatform(receipt.OS, receipt.Arch)
	if err != nil {
		return fmt.Errorf("receipt platform: %w", err)
	}
	parsedVersion, err := ParseReleaseVersion(receipt.Version)
	if err != nil {
		return fmt.Errorf("receipt version: %w", err)
	}
	if receipt.Version != parsedVersion.Version {
		return fmt.Errorf("receipt version %q must be canonical (%q)", receipt.Version, parsedVersion.Version)
	}
	if receipt.Tag != parsedVersion.Tag {
		return fmt.Errorf("receipt tag %q does not match expected %q", receipt.Tag, parsedVersion.Tag)
	}
	if receipt.ServerTag != parsedVersion.ServerTag {
		return fmt.Errorf("receipt server_tag %q does not match expected %q", receipt.ServerTag, parsedVersion.ServerTag)
	}
	if receipt.BinaryName != platform.BinaryName {
		return fmt.Errorf("receipt binary_name %q does not match expected %q", receipt.BinaryName, platform.BinaryName)
	}
	if receipt.ArchiveName != policy.ArchiveName(parsedVersion.Version, platform) {
		return fmt.Errorf("receipt archive_name %q does not match expected %q", receipt.ArchiveName, policy.ArchiveName(parsedVersion.Version, platform))
	}
	if receipt.SBOMName != policy.SBOMName(parsedVersion.Version, platform) {
		return fmt.Errorf("receipt sbom_name %q does not match expected %q", receipt.SBOMName, policy.SBOMName(parsedVersion.Version, platform))
	}
	if err := ValidateCommitSHA(receipt.Commit); err != nil {
		return fmt.Errorf("receipt commit: %w", err)
	}
	if err := ValidateSHA256Hex(receipt.BinarySHA256); err != nil {
		return fmt.Errorf("receipt binary_sha256: %w", err)
	}
	if err := ValidateSHA256Hex(receipt.ArchiveSHA256); err != nil {
		return fmt.Errorf("receipt archive_sha256: %w", err)
	}
	if err := ValidateSHA256Hex(receipt.SBOMSHA256); err != nil {
		return fmt.Errorf("receipt sbom_sha256: %w", err)
	}
	if err := ValidateSHA256Hex(receipt.ChecksumsSHA256); err != nil {
		return fmt.Errorf("receipt checksums_sha256: %w", err)
	}
	if receipt.VerifiedAt.IsZero() {
		return errors.New("receipt verified_at must not be zero")
	}
	return nil
}

// WriteReceiptAtomic validates and atomically writes a receipt file with mode 0600.
func WriteReceiptAtomic(path string, receipt Receipt, policy Policy) error {
	receipt.VerifiedAt = receipt.VerifiedAt.UTC()
	if err := ValidateReceipt(receipt, policy); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write receipt through symlink %q", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular receipt path %q", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat receipt %q: %w", path, err)
	}

	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create receipt directory %q: %w", directory, err)
	}

	encoded, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return fmt.Errorf("encode receipt: %w", err)
	}
	encoded = append(encoded, '\n')

	return writeFileAtomic(path, encoded, 0o600)
}

// VerifyBinaryAgainstReceipt compares the SHA-256 digest of binaryPath against
// the cached verification receipt at receiptPath, validated against policy.
func VerifyBinaryAgainstReceipt(binaryPath, receiptPath string, policy Policy) (ReceiptCheckResult, error) {
	result := ReceiptCheckResult{
		ReceiptPath: receiptPath,
	}

	receipt, err := LoadReceipt(receiptPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			result.Status = ReceiptStatusMissing
			result.Reason = "verification receipt not found"
			return result, nil
		}
		result.Status = ReceiptStatusInvalid
		result.Reason = err.Error()
		return result, nil
	}
	if err := ValidateReceipt(receipt, policy); err != nil {
		result.Status = ReceiptStatusInvalid
		result.Reason = err.Error()
		return result, nil
	}
	result.Receipt = &receipt

	digest, err := SHA256File(binaryPath)
	if err != nil {
		return result, fmt.Errorf("hash binary %q: %w", binaryPath, err)
	}
	result.BinarySHA256 = digest

	if digest != receipt.BinarySHA256 {
		result.Status = ReceiptStatusMismatch
		result.Reason = fmt.Sprintf("binary digest %s does not match cached receipt digest %s", digest, receipt.BinarySHA256)
		return result, nil
	}

	result.Status = ReceiptStatusCachedMatch
	result.Reason = "binary digest matches cached verification receipt"
	return result, nil
}

// SHA256File computes the lowercase hexadecimal SHA-256 digest of a file.
func SHA256File(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = file.Close()
	}()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// SHA256Bytes computes the lowercase hexadecimal SHA-256 digest of data.
func SHA256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	tempFile, err := os.CreateTemp(directory, ".boveda-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", directory, err)
	}
	tempPath := tempFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()

	if err := tempFile.Chmod(mode); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("chmod temp file %q: %w", tempPath, err)
	}
	if _, err := tempFile.Write(content); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write temp file %q: %w", tempPath, err)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync temp file %q: %w", tempPath, err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temp file %q: %w", tempPath, err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", path, err)
	}
	cleanup = false
	return nil
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	PolicySchemaVersion  = 1
	ReceiptSchemaVersion = 1
)

//go:embed policy.json
var embeddedPolicyJSON []byte

var (
	commitSHARegexp  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256HexRegexp  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	semverRegexp     = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
	repositoryRegexp = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// PlatformSpec mirrors one release target in server/.goreleaser.yaml.
type PlatformSpec struct {
	GOOS          string `json:"goos"`
	GOARCH        string `json:"goarch"`
	ArchiveFormat string `json:"archive_format"`
	BinaryName    string `json:"binary_name"`
}

// Policy defines the single trusted verifier policy shared by release staging,
// pre-promotion verification, local installation helpers, and diagnostics.
type Policy struct {
	SchemaVersion             int            `json:"schema_version"`
	ProjectName               string         `json:"project_name"`
	Repository                string         `json:"repository"`
	GitHubHost                string         `json:"github_host"`
	OIDCIssuer                string         `json:"oidc_issuer"`
	ReleaseWorkflow           string         `json:"release_workflow"`
	CertificateIdentityRegexp string         `json:"certificate_identity_regexp"`
	AttestationPredicateType  string         `json:"attestation_predicate_type"`
	ChecksumsFilename         string         `json:"checksums_filename"`
	ChecksumsBundleFilename   string         `json:"checksums_bundle_filename"`
	SBOMExtension             string         `json:"sbom_extension"`
	ReceiptSchemaVersion      int            `json:"receipt_schema_version"`
	Platforms                 []PlatformSpec `json:"platforms"`
}

// ReleaseVersion holds the normalized identifiers for a server release tag.
type ReleaseVersion struct {
	Version    string
	Tag        string
	ServerTag  string
	Prerelease bool
	Major      string
	Minor      string
	Patch      string
}

// DefaultPolicy returns the embedded canonical verifier policy.
func DefaultPolicy() Policy {
	policy, err := ParsePolicy(embeddedPolicyJSON)
	if err != nil {
		panic(fmt.Sprintf("releaseverify: invalid embedded policy.json: %v", err))
	}
	return policy
}

// LoadPolicy reads and strictly validates a verifier policy JSON file from disk.
func LoadPolicy(path string) (Policy, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Policy{}, fmt.Errorf("stat policy %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Policy{}, fmt.Errorf("policy %q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return Policy{}, fmt.Errorf("policy %q must be a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy %q: %w", path, err)
	}
	return ParsePolicy(data)
}

// ParsePolicy strictly decodes and validates a verifier policy JSON payload.
func ParsePolicy(data []byte) (Policy, error) {
	var policy Policy
	if err := decodeStrictJSON(data, &policy); err != nil {
		return Policy{}, fmt.Errorf("decode verifier policy: %w", err)
	}
	if err := policy.Validate(); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

// Validate enforces fail-closed invariants on the verifier policy.
func (policy Policy) Validate() error {
	if policy.SchemaVersion != PolicySchemaVersion {
		return fmt.Errorf("unsupported policy schema_version %d (expected %d)", policy.SchemaVersion, PolicySchemaVersion)
	}
	if policy.ReceiptSchemaVersion != ReceiptSchemaVersion {
		return fmt.Errorf("unsupported receipt_schema_version %d (expected %d)", policy.ReceiptSchemaVersion, ReceiptSchemaVersion)
	}
	if strings.TrimSpace(policy.ProjectName) == "" || strings.ContainsAny(policy.ProjectName, "/\\ \t\r\n") {
		return fmt.Errorf("invalid project_name %q", policy.ProjectName)
	}
	if !repositoryRegexp.MatchString(policy.Repository) {
		return fmt.Errorf("invalid repository %q", policy.Repository)
	}
	if strings.TrimSpace(policy.GitHubHost) == "" || strings.ContainsAny(policy.GitHubHost, "/\\ \t\r\n") {
		return fmt.Errorf("invalid github_host %q", policy.GitHubHost)
	}
	if !strings.HasPrefix(policy.OIDCIssuer, "https://") {
		return fmt.Errorf("oidc_issuer %q must use https://", policy.OIDCIssuer)
	}
	if !strings.HasPrefix(policy.ReleaseWorkflow, policy.Repository+"/.github/workflows/") {
		return fmt.Errorf("release_workflow %q must belong to %q under .github/workflows/", policy.ReleaseWorkflow, policy.Repository)
	}
	if strings.TrimSpace(policy.CertificateIdentityRegexp) == "" {
		return errors.New("certificate_identity_regexp must not be empty")
	}
	if _, err := regexp.Compile(policy.CertificateIdentityRegexp); err != nil {
		return fmt.Errorf("invalid certificate_identity_regexp: %w", err)
	}
	if strings.TrimSpace(policy.AttestationPredicateType) == "" {
		return errors.New("attestation_predicate_type must not be empty")
	}
	if err := validateSafeFilename(policy.ChecksumsFilename); err != nil {
		return fmt.Errorf("invalid checksums_filename: %w", err)
	}
	if err := validateSafeFilename(policy.ChecksumsBundleFilename); err != nil {
		return fmt.Errorf("invalid checksums_bundle_filename: %w", err)
	}
	if !strings.HasPrefix(policy.SBOMExtension, ".") || strings.ContainsAny(policy.SBOMExtension, "/\\ \t\r\n") {
		return fmt.Errorf("invalid sbom_extension %q", policy.SBOMExtension)
	}
	if len(policy.Platforms) == 0 {
		return errors.New("platforms must not be empty")
	}

	seen := make(map[string]struct{}, len(policy.Platforms))
	for _, platform := range policy.Platforms {
		if platform.GOOS == "" || platform.GOARCH == "" {
			return fmt.Errorf("platform entry missing goos/goarch: %+v", platform)
		}
		key := platform.GOOS + "/" + platform.GOARCH
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate platform %q in policy", key)
		}
		seen[key] = struct{}{}
		if platform.ArchiveFormat != "tar.gz" && platform.ArchiveFormat != "zip" {
			return fmt.Errorf("unsupported archive_format %q for %s", platform.ArchiveFormat, key)
		}
		if err := validateSafeFilename(platform.BinaryName); err != nil {
			return fmt.Errorf("invalid binary_name for %s: %w", key, err)
		}
	}
	return nil
}

// SourceRepositoryURI returns the canonical HTTPS URI for the trusted repository.
func (policy Policy) SourceRepositoryURI() string {
	return "https://" + policy.GitHubHost + "/" + policy.Repository
}

// CompileCertificateIdentityRegexp compiles the policy's certificate SAN pattern.
func (policy Policy) CompileCertificateIdentityRegexp() (*regexp.Regexp, error) {
	return regexp.Compile(policy.CertificateIdentityRegexp)
}

// LookupPlatform finds the trusted PlatformSpec for the given GOOS and GOARCH.
func (policy Policy) LookupPlatform(goos, goarch string) (PlatformSpec, error) {
	normalizedOS := strings.TrimSpace(goos)
	normalizedArch := strings.TrimSpace(goarch)
	for _, platform := range policy.Platforms {
		if platform.GOOS == normalizedOS && platform.GOARCH == normalizedArch {
			return platform, nil
		}
	}
	return PlatformSpec{}, fmt.Errorf("unsupported platform %q/%q", goos, goarch)
}

// ArchiveName returns the canonical GoReleaser archive filename for a release platform.
func (policy Policy) ArchiveName(version string, platform PlatformSpec) string {
	return fmt.Sprintf("%s_%s_%s_%s.%s", policy.ProjectName, version, platform.GOOS, platform.GOARCH, platform.ArchiveFormat)
}

// SBOMName returns the canonical SPDX JSON SBOM filename for a release platform.
func (policy Policy) SBOMName(version string, platform PlatformSpec) string {
	return fmt.Sprintf("%s_%s_%s_%s%s", policy.ProjectName, version, platform.GOOS, platform.GOARCH, policy.SBOMExtension)
}

// RawBinarySubjectName returns the unique manifest/attestation subject name for a raw binary.
func (policy Policy) RawBinarySubjectName(version string, platform PlatformSpec) string {
	extension := ""
	if strings.HasSuffix(platform.BinaryName, ".exe") {
		extension = ".exe"
	}
	return fmt.Sprintf("%s_%s_%s_%s%s", policy.ProjectName, version, platform.GOOS, platform.GOARCH, extension)
}

// ExpectedManifestSubjects returns the sorted exact set of subjects required in checksums.txt.
func (policy Policy) ExpectedManifestSubjects(version string) []string {
	subjects := make([]string, 0, len(policy.Platforms)*3)
	for _, platform := range policy.Platforms {
		subjects = append(subjects,
			policy.ArchiveName(version, platform),
			policy.SBOMName(version, platform),
			policy.RawBinarySubjectName(version, platform),
		)
	}
	sort.Strings(subjects)
	return subjects
}

// ExpectedReleaseAssetNames returns the sorted exact set of files published to a GitHub Release.
func (policy Policy) ExpectedReleaseAssetNames(version string) []string {
	assets := make([]string, 0, len(policy.Platforms)*2+2)
	for _, platform := range policy.Platforms {
		assets = append(assets,
			policy.ArchiveName(version, platform),
			policy.SBOMName(version, platform),
		)
	}
	assets = append(assets, policy.ChecksumsFilename, policy.ChecksumsBundleFilename)
	sort.Strings(assets)
	return assets
}

// ParseReleaseVersion parses a stable or prerelease server version, tag, or server/v* tag.
func ParseReleaseVersion(raw string) (ReleaseVersion, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ReleaseVersion{}, errors.New("version must not be empty")
	}
	trimmed = strings.TrimPrefix(trimmed, "server/")
	trimmed = strings.TrimPrefix(trimmed, "v")

	matches := semverRegexp.FindStringSubmatch(trimmed)
	if matches == nil {
		return ReleaseVersion{}, fmt.Errorf("invalid semantic version %q", raw)
	}
	prerelease := matches[4]
	if prerelease != "" {
		for segment := range strings.SplitSeq(prerelease, ".") {
			if len(segment) > 1 && segment[0] == '0' && isAllDigits(segment) {
				return ReleaseVersion{}, fmt.Errorf("invalid semantic version %q: numeric prerelease identifier %q has leading zero", raw, segment)
			}
		}
	}
	return ReleaseVersion{
		Version:    trimmed,
		Tag:        "v" + trimmed,
		ServerTag:  "server/v" + trimmed,
		Prerelease: prerelease != "",
		Major:      matches[1],
		Minor:      matches[2],
		Patch:      matches[3],
	}, nil
}

// ValidateCommitSHA verifies that value is a 40-character lowercase hexadecimal Git commit SHA.
func ValidateCommitSHA(value string) error {
	if !commitSHARegexp.MatchString(value) {
		return fmt.Errorf("invalid commit SHA %q (expected 40 lowercase hex characters)", value)
	}
	return nil
}

// ValidateSHA256Hex verifies that value is a 64-character lowercase hexadecimal SHA-256 digest.
func ValidateSHA256Hex(value string) error {
	if !sha256HexRegexp.MatchString(value) {
		return fmt.Errorf("invalid SHA-256 digest %q (expected 64 lowercase hex characters)", value)
	}
	return nil
}

func validateSafeFilename(name string) error {
	if name == "" {
		return errors.New("filename must not be empty")
	}
	if name == "." || name == ".." {
		return fmt.Errorf("unsafe filename %q", name)
	}
	if strings.ContainsAny(name, "/\\\x00\r\n") || strings.Contains(name, "..") {
		return fmt.Errorf("unsafe filename %q", name)
	}
	return nil
}

func isAllDigits(value string) bool {
	if value == "" {
		return false
	}
	for index := range len(value) {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}

func decodeStrictJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
}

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
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	StageManifestSchemaVersion = 1
	StageManifestFilename      = "stage-manifest.json"
)

// StageManifest records immutable digests for one staged server release keyed
// by tag and commit so verification and publication always operate on the exact
// same bytes without rebuilding.
type StageManifest struct {
	SchemaVersion         int               `json:"schema_version"`
	PolicySchemaVersion   int               `json:"policy_schema_version"`
	Repository            string            `json:"repository"`
	Tag                   string            `json:"tag"`
	ServerTag             string            `json:"server_tag"`
	Version               string            `json:"version"`
	Prerelease            bool              `json:"prerelease"`
	Commit                string            `json:"commit"`
	CreatedAt             time.Time         `json:"created_at"`
	Assets                map[string]string `json:"assets"`
	Binaries              map[string]string `json:"binaries"`
	ChecksumsSHA256       string            `json:"checksums_sha256"`
	ChecksumsBundleSHA256 string            `json:"checksums_bundle_sha256,omitempty"`
	CaskFilename          string            `json:"cask_filename"`
	CaskSHA256            string            `json:"cask_sha256"`
	ChangelogFilename     string            `json:"changelog_filename,omitempty"`
	ChangelogSHA256       string            `json:"changelog_sha256,omitempty"`
	StageDigest           string            `json:"stage_digest"`
}

// StageOptions configures staging from a GoReleaser dist directory.
type StageOptions struct {
	Policy    Policy
	DistDir   string
	StageDir  string
	Version   string
	Commit    string
	CreatedAt time.Time
}

type goreleaserArtifact struct {
	Name   string         `json:"name"`
	Path   string         `json:"path"`
	GOOS   string         `json:"goos"`
	GOARCH string         `json:"goarch"`
	Type   string         `json:"type"`
	Extra  map[string]any `json:"extra"`
}

// StageFromGoReleaser copies exact GoReleaser outputs into an immutable stage
// directory, generates deterministic per-binary SPDX 2.3 JSON SBOMs, writes the
// canonical 18-entry checksums.txt manifest, validates the generated Homebrew
// cask, and writes stage-manifest.json.
func StageFromGoReleaser(opts StageOptions) (StageManifest, error) {
	if err := opts.Policy.Validate(); err != nil {
		return StageManifest{}, err
	}
	parsedVersion, err := ParseReleaseVersion(opts.Version)
	if err != nil {
		return StageManifest{}, err
	}
	if err := ValidateCommitSHA(opts.Commit); err != nil {
		return StageManifest{}, err
	}
	if strings.TrimSpace(opts.DistDir) == "" || strings.TrimSpace(opts.StageDir) == "" {
		return StageManifest{}, errors.New("dist_dir and stage_dir must be provided")
	}

	createdAt := opts.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	artifactsData, err := os.ReadFile(filepath.Join(opts.DistDir, "artifacts.json"))
	if err != nil {
		return StageManifest{}, fmt.Errorf("read GoReleaser artifacts.json: %w", err)
	}
	var artifacts []goreleaserArtifact
	if err := json.Unmarshal(artifactsData, &artifacts); err != nil {
		return StageManifest{}, fmt.Errorf("parse GoReleaser artifacts.json: %w", err)
	}

	binariesByPlatform := make(map[string]goreleaserArtifact)
	archivesByPlatform := make(map[string]goreleaserArtifact)
	var caskArtifact *goreleaserArtifact

	for index := range artifacts {
		artifact := artifacts[index]
		key := artifact.GOOS + "/" + artifact.GOARCH
		switch artifact.Type {
		case "Binary":
			if _, duplicate := binariesByPlatform[key]; duplicate {
				return StageManifest{}, fmt.Errorf("duplicate GoReleaser binary artifact for %s", key)
			}
			binariesByPlatform[key] = artifact
		case "Archive":
			if _, duplicate := archivesByPlatform[key]; duplicate {
				return StageManifest{}, fmt.Errorf("duplicate GoReleaser archive artifact for %s", key)
			}
			archivesByPlatform[key] = artifact
		case "Homebrew Cask":
			if caskArtifact != nil {
				return StageManifest{}, errors.New("duplicate GoReleaser Homebrew Cask artifact")
			}
			copied := artifact
			caskArtifact = &copied
		}
	}

	if err := os.RemoveAll(opts.StageDir); err != nil {
		return StageManifest{}, fmt.Errorf("clean stage dir %q: %w", opts.StageDir, err)
	}
	assetsDir := filepath.Join(opts.StageDir, "assets")
	binariesDir := filepath.Join(opts.StageDir, "binaries")
	metaDir := filepath.Join(opts.StageDir, "meta")
	extractDir := filepath.Join(opts.StageDir, ".verify-extract")
	for _, directory := range []string{assetsDir, binariesDir, metaDir, extractDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return StageManifest{}, fmt.Errorf("create staging dir %q: %w", directory, err)
		}
	}
	defer func() {
		_ = os.RemoveAll(extractDir)
	}()

	manifestEntries := make(map[string]string, len(opts.Policy.Platforms)*3)
	stagedAssets := make(map[string]string, len(opts.Policy.Platforms)*2+2)
	stagedBinaries := make(map[string]string, len(opts.Policy.Platforms))
	archiveDigests := make(map[string]string, len(opts.Policy.Platforms))

	for _, platform := range opts.Policy.Platforms {
		key := platform.GOOS + "/" + platform.GOARCH
		binArt, ok := binariesByPlatform[key]
		if !ok {
			return StageManifest{}, fmt.Errorf("GoReleaser artifacts.json missing binary for %s", key)
		}
		archiveArt, ok := archivesByPlatform[key]
		if !ok {
			return StageManifest{}, fmt.Errorf("GoReleaser artifacts.json missing archive for %s", key)
		}

		expectedArchiveName := opts.Policy.ArchiveName(parsedVersion.Version, platform)
		if archiveArt.Name != expectedArchiveName {
			return StageManifest{}, fmt.Errorf("GoReleaser archive name %q does not match expected %q", archiveArt.Name, expectedArchiveName)
		}
		if binArt.Name != platform.BinaryName {
			return StageManifest{}, fmt.Errorf("GoReleaser binary name %q does not match expected %q", binArt.Name, platform.BinaryName)
		}

		sourceArchivePath := resolveGoReleaserPath(opts.DistDir, archiveArt.Path)
		sourceBinaryPath := resolveGoReleaserPath(opts.DistDir, binArt.Path)

		stagedArchivePath := filepath.Join(assetsDir, expectedArchiveName)
		archiveDigest, err := copyFileAndHash(sourceArchivePath, stagedArchivePath, 0o644)
		if err != nil {
			return StageManifest{}, fmt.Errorf("stage archive %q: %w", expectedArchiveName, err)
		}

		rawBinarySubject := opts.Policy.RawBinarySubjectName(parsedVersion.Version, platform)
		stagedBinaryPath := filepath.Join(binariesDir, rawBinarySubject)
		binaryDigest, err := copyFileAndHash(sourceBinaryPath, stagedBinaryPath, 0o755)
		if err != nil {
			return StageManifest{}, fmt.Errorf("stage raw binary %q: %w", rawBinarySubject, err)
		}

		// Prove the staged archive extracts safely and contains the exact raw binary bytes.
		extractedPath := filepath.Join(extractDir, rawBinarySubject)
		extractedDigest, err := InspectAndExtractBinary(stagedArchivePath, platform.ArchiveFormat, platform.BinaryName, extractedPath)
		if err != nil {
			return StageManifest{}, fmt.Errorf("verify staged archive %q: %w", expectedArchiveName, err)
		}
		if extractedDigest != binaryDigest {
			return StageManifest{}, fmt.Errorf("archive %q extracted binary digest %s does not match GoReleaser raw binary digest %s", expectedArchiveName, extractedDigest, binaryDigest)
		}

		sbomBytes, err := GenerateBinarySBOM(stagedBinaryPath, SBOMOptions{
			Policy:    opts.Policy,
			Version:   parsedVersion,
			Commit:    opts.Commit,
			Platform:  platform,
			CreatedAt: createdAt,
		})
		if err != nil {
			return StageManifest{}, fmt.Errorf("generate SBOM for %s: %w", key, err)
		}
		if err := ValidateBinarySBOM(sbomBytes, opts.Policy, parsedVersion.Version, platform, binaryDigest); err != nil {
			return StageManifest{}, fmt.Errorf("validate generated SBOM for %s: %w", key, err)
		}

		sbomName := opts.Policy.SBOMName(parsedVersion.Version, platform)
		stagedSBOMPath := filepath.Join(assetsDir, sbomName)
		if err := os.WriteFile(stagedSBOMPath, sbomBytes, 0o644); err != nil {
			return StageManifest{}, fmt.Errorf("write staged SBOM %q: %w", sbomName, err)
		}
		sbomDigest := SHA256Bytes(sbomBytes)

		manifestEntries[expectedArchiveName] = archiveDigest
		manifestEntries[sbomName] = sbomDigest
		manifestEntries[rawBinarySubject] = binaryDigest

		stagedAssets[expectedArchiveName] = archiveDigest
		stagedAssets[sbomName] = sbomDigest
		stagedBinaries[rawBinarySubject] = binaryDigest
		archiveDigests[key] = archiveDigest
	}

	if err := ValidateChecksumsForVersion(manifestEntries, opts.Policy, parsedVersion.Version); err != nil {
		return StageManifest{}, fmt.Errorf("validate staged checksums manifest: %w", err)
	}
	checksumsData, err := FormatChecksums(manifestEntries)
	if err != nil {
		return StageManifest{}, fmt.Errorf("format checksums manifest: %w", err)
	}
	stagedChecksumsPath := filepath.Join(assetsDir, opts.Policy.ChecksumsFilename)
	if err := os.WriteFile(stagedChecksumsPath, checksumsData, 0o644); err != nil {
		return StageManifest{}, fmt.Errorf("write staged %s: %w", opts.Policy.ChecksumsFilename, err)
	}
	checksumsDigest := SHA256Bytes(checksumsData)
	stagedAssets[opts.Policy.ChecksumsFilename] = checksumsDigest

	if caskArtifact == nil {
		return StageManifest{}, errors.New("GoReleaser artifacts.json is missing Homebrew Cask artifact")
	}
	sourceCaskPath := resolveGoReleaserPath(opts.DistDir, caskArtifact.Path)
	caskData, err := os.ReadFile(sourceCaskPath)
	if err != nil {
		return StageManifest{}, fmt.Errorf("read GoReleaser Homebrew cask %q: %w", sourceCaskPath, err)
	}
	if err := ValidateHomebrewCask(caskData, opts.Policy, parsedVersion.Version, archiveDigests); err != nil {
		return StageManifest{}, fmt.Errorf("validate staged Homebrew cask: %w", err)
	}
	stagedCaskFilename := filepath.Base(sourceCaskPath)
	if err := os.WriteFile(filepath.Join(metaDir, stagedCaskFilename), caskData, 0o644); err != nil {
		return StageManifest{}, fmt.Errorf("write staged Homebrew cask: %w", err)
	}
	caskDigest := SHA256Bytes(caskData)

	changelogFilename := ""
	changelogDigest := ""
	sourceChangelogPath := filepath.Join(opts.DistDir, "CHANGELOG.md")
	if changelogData, err := os.ReadFile(sourceChangelogPath); err == nil {
		changelogFilename = "CHANGELOG.md"
		if writeErr := os.WriteFile(filepath.Join(metaDir, changelogFilename), changelogData, 0o644); writeErr != nil {
			return StageManifest{}, fmt.Errorf("write staged CHANGELOG.md: %w", writeErr)
		}
		changelogDigest = SHA256Bytes(changelogData)
	} else if !errors.Is(err, os.ErrNotExist) {
		return StageManifest{}, fmt.Errorf("read GoReleaser CHANGELOG.md: %w", err)
	}

	manifest := StageManifest{
		SchemaVersion:       StageManifestSchemaVersion,
		PolicySchemaVersion: opts.Policy.SchemaVersion,
		Repository:          opts.Policy.Repository,
		Tag:                 parsedVersion.Tag,
		ServerTag:           parsedVersion.ServerTag,
		Version:             parsedVersion.Version,
		Prerelease:          parsedVersion.Prerelease,
		Commit:              opts.Commit,
		CreatedAt:           createdAt,
		Assets:              stagedAssets,
		Binaries:            stagedBinaries,
		ChecksumsSHA256:     checksumsDigest,
		CaskFilename:        stagedCaskFilename,
		CaskSHA256:          caskDigest,
		ChangelogFilename:   changelogFilename,
		ChangelogSHA256:     changelogDigest,
	}
	manifest.StageDigest, err = computeStageDigest(manifest)
	if err != nil {
		return StageManifest{}, err
	}

	if err := writeStageManifest(filepath.Join(opts.StageDir, StageManifestFilename), manifest); err != nil {
		return StageManifest{}, err
	}
	return manifest, nil
}

// RecordChecksumsBundle hashes the signed Sigstore bundle for checksums.txt,
// records it in stage-manifest.json, and updates stage_digest.
func RecordChecksumsBundle(stageDir string, policy Policy) (StageManifest, error) {
	if err := policy.Validate(); err != nil {
		return StageManifest{}, err
	}
	manifest, err := LoadStageManifest(filepath.Join(stageDir, StageManifestFilename))
	if err != nil {
		return StageManifest{}, err
	}
	bundlePath := filepath.Join(stageDir, "assets", policy.ChecksumsBundleFilename)
	bundleDigest, err := SHA256File(bundlePath)
	if err != nil {
		return StageManifest{}, fmt.Errorf("hash signed bundle %q: %w", bundlePath, err)
	}
	if _, err := ParseSigstoreBundleCertificate(bundlePath); err != nil {
		return StageManifest{}, fmt.Errorf("parse signed bundle %q: %w", bundlePath, err)
	}
	if manifest.Assets == nil {
		manifest.Assets = make(map[string]string)
	}
	manifest.Assets[policy.ChecksumsBundleFilename] = bundleDigest
	manifest.ChecksumsBundleSHA256 = bundleDigest
	manifest.StageDigest, err = computeStageDigest(manifest)
	if err != nil {
		return StageManifest{}, err
	}
	if err := writeStageManifest(filepath.Join(stageDir, StageManifestFilename), manifest); err != nil {
		return StageManifest{}, err
	}
	return manifest, nil
}

// LoadStageManifest reads and strictly decodes stage-manifest.json.
func LoadStageManifest(path string) (StageManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return StageManifest{}, fmt.Errorf("read stage manifest %q: %w", path, err)
	}
	var manifest StageManifest
	if err := decodeStrictJSON(data, &manifest); err != nil {
		return StageManifest{}, fmt.Errorf("decode stage manifest %q: %w", path, err)
	}
	return manifest, nil
}

// VerifyStageIntegrity re-hashes every staged asset, binary, SBOM, checksums
// manifest, bundle, and Homebrew cask on disk and verifies stage_digest.
func VerifyStageIntegrity(stageDir, expectedStageDigest string, policy Policy) (StageManifest, error) {
	if err := policy.Validate(); err != nil {
		return StageManifest{}, err
	}
	manifest, err := LoadStageManifest(filepath.Join(stageDir, StageManifestFilename))
	if err != nil {
		return StageManifest{}, err
	}
	if manifest.SchemaVersion != StageManifestSchemaVersion {
		return StageManifest{}, fmt.Errorf("unsupported stage manifest schema_version %d", manifest.SchemaVersion)
	}
	if manifest.PolicySchemaVersion != policy.SchemaVersion {
		return StageManifest{}, fmt.Errorf("stage manifest policy_schema_version %d does not match %d", manifest.PolicySchemaVersion, policy.SchemaVersion)
	}
	if manifest.Repository != policy.Repository {
		return StageManifest{}, fmt.Errorf("stage manifest repository %q does not match %q", manifest.Repository, policy.Repository)
	}
	parsedVersion, err := ParseReleaseVersion(manifest.Version)
	if err != nil {
		return StageManifest{}, fmt.Errorf("stage manifest version: %w", err)
	}
	if manifest.Tag != parsedVersion.Tag || manifest.ServerTag != parsedVersion.ServerTag || manifest.Prerelease != parsedVersion.Prerelease {
		return StageManifest{}, errors.New("stage manifest tag/server_tag/prerelease metadata is inconsistent")
	}
	if err := ValidateCommitSHA(manifest.Commit); err != nil {
		return StageManifest{}, fmt.Errorf("stage manifest commit: %w", err)
	}
	if manifest.ChecksumsBundleSHA256 == "" {
		return StageManifest{}, errors.New("stage manifest is missing checksums_bundle_sha256")
	}

	recomputedStageDigest, err := computeStageDigest(manifest)
	if err != nil {
		return StageManifest{}, err
	}
	if recomputedStageDigest != manifest.StageDigest {
		return StageManifest{}, fmt.Errorf("stage manifest digest mismatch (recorded %s, computed %s)", manifest.StageDigest, recomputedStageDigest)
	}
	if expectedStageDigest != "" && manifest.StageDigest != expectedStageDigest {
		return StageManifest{}, fmt.Errorf("stage digest %s does not match expected %s", manifest.StageDigest, expectedStageDigest)
	}

	expectedAssets := policy.ExpectedReleaseAssetNames(parsedVersion.Version)
	if len(manifest.Assets) != len(expectedAssets) {
		return StageManifest{}, fmt.Errorf("stage manifest lists %d assets (expected %d)", len(manifest.Assets), len(expectedAssets))
	}
	for _, assetName := range expectedAssets {
		recordedDigest, ok := manifest.Assets[assetName]
		if !ok {
			return StageManifest{}, fmt.Errorf("stage manifest is missing asset %q", assetName)
		}
		actualDigest, err := SHA256File(filepath.Join(stageDir, "assets", assetName))
		if err != nil {
			return StageManifest{}, fmt.Errorf("hash staged asset %q: %w", assetName, err)
		}
		if actualDigest != recordedDigest {
			return StageManifest{}, fmt.Errorf("staged asset %q digest %s does not match manifest %s", assetName, actualDigest, recordedDigest)
		}
	}

	if manifest.Assets[policy.ChecksumsFilename] != manifest.ChecksumsSHA256 {
		return StageManifest{}, errors.New("stage manifest checksums_sha256 disagrees with assets map")
	}
	if manifest.Assets[policy.ChecksumsBundleFilename] != manifest.ChecksumsBundleSHA256 {
		return StageManifest{}, errors.New("stage manifest checksums_bundle_sha256 disagrees with assets map")
	}

	checksumsData, err := os.ReadFile(filepath.Join(stageDir, "assets", policy.ChecksumsFilename))
	if err != nil {
		return StageManifest{}, fmt.Errorf("read staged checksums: %w", err)
	}
	checksumsEntries, err := ParseChecksums(checksumsData)
	if err != nil {
		return StageManifest{}, err
	}
	if err := ValidateChecksumsForVersion(checksumsEntries, policy, parsedVersion.Version); err != nil {
		return StageManifest{}, err
	}

	archiveDigests := make(map[string]string, len(policy.Platforms))
	for _, platform := range policy.Platforms {
		key := platform.GOOS + "/" + platform.GOARCH
		archiveName := policy.ArchiveName(parsedVersion.Version, platform)
		sbomName := policy.SBOMName(parsedVersion.Version, platform)
		binarySubject := policy.RawBinarySubjectName(parsedVersion.Version, platform)

		if checksumsEntries[archiveName] != manifest.Assets[archiveName] {
			return StageManifest{}, fmt.Errorf("checksums.txt digest for %q does not match staged archive", archiveName)
		}
		if checksumsEntries[sbomName] != manifest.Assets[sbomName] {
			return StageManifest{}, fmt.Errorf("checksums.txt digest for %q does not match staged SBOM", sbomName)
		}

		recordedBinaryDigest, ok := manifest.Binaries[binarySubject]
		if !ok {
			return StageManifest{}, fmt.Errorf("stage manifest is missing raw binary %q", binarySubject)
		}
		actualBinaryDigest, err := SHA256File(filepath.Join(stageDir, "binaries", binarySubject))
		if err != nil {
			return StageManifest{}, fmt.Errorf("hash staged raw binary %q: %w", binarySubject, err)
		}
		if actualBinaryDigest != recordedBinaryDigest {
			return StageManifest{}, fmt.Errorf("staged raw binary %q digest %s does not match manifest %s", binarySubject, actualBinaryDigest, recordedBinaryDigest)
		}
		if checksumsEntries[binarySubject] != actualBinaryDigest {
			return StageManifest{}, fmt.Errorf("checksums.txt digest for %q does not match staged raw binary", binarySubject)
		}

		sbomData, err := os.ReadFile(filepath.Join(stageDir, "assets", sbomName))
		if err != nil {
			return StageManifest{}, fmt.Errorf("read staged SBOM %q: %w", sbomName, err)
		}
		if err := ValidateBinarySBOM(sbomData, policy, parsedVersion.Version, platform, actualBinaryDigest); err != nil {
			return StageManifest{}, fmt.Errorf("staged SBOM %q: %w", sbomName, err)
		}
		archiveDigests[key] = manifest.Assets[archiveName]
	}

	caskData, err := os.ReadFile(filepath.Join(stageDir, "meta", manifest.CaskFilename))
	if err != nil {
		return StageManifest{}, fmt.Errorf("read staged Homebrew cask %q: %w", manifest.CaskFilename, err)
	}
	if SHA256Bytes(caskData) != manifest.CaskSHA256 {
		return StageManifest{}, errors.New("staged Homebrew cask digest does not match stage manifest")
	}
	if err := ValidateHomebrewCask(caskData, policy, parsedVersion.Version, archiveDigests); err != nil {
		return StageManifest{}, fmt.Errorf("staged Homebrew cask validation failed: %w", err)
	}

	if manifest.ChangelogFilename != "" {
		actualChangelogDigest, err := SHA256File(filepath.Join(stageDir, "meta", manifest.ChangelogFilename))
		if err != nil {
			return StageManifest{}, fmt.Errorf("hash staged changelog: %w", err)
		}
		if actualChangelogDigest != manifest.ChangelogSHA256 {
			return StageManifest{}, errors.New("staged changelog digest does not match stage manifest")
		}
	}

	return manifest, nil
}

var (
	caskVersionRegexp = regexp.MustCompile(`(?m)^\s*version\s+"([^"]+)"\s*$`)
	caskURLRegexp     = regexp.MustCompile(`url\s+"([^"]+)"`)
	caskSHA256Regexp  = regexp.MustCompile(`sha256\s+"([0-9a-f]{64})"`)
)

// ValidateHomebrewCask verifies that a GoReleaser-generated Homebrew cask
// declares the exact expected version and matching SHA-256 digests for all
// darwin and linux archives.
func ValidateHomebrewCask(caskData []byte, policy Policy, version string, archiveDigests map[string]string) error {
	content := string(caskData)
	versionMatch := caskVersionRegexp.FindStringSubmatch(content)
	if versionMatch == nil {
		return errors.New("homebrew cask is missing version declaration")
	}
	if versionMatch[1] != version {
		return fmt.Errorf("homebrew cask version %q does not match expected %q", versionMatch[1], version)
	}

	parsed := parseHomebrewCaskDigests(content)
	for _, platform := range policy.Platforms {
		if platform.GOOS != "darwin" && platform.GOOS != "linux" {
			continue
		}
		key := platform.GOOS + "/" + platform.GOARCH
		expectedDigest, ok := archiveDigests[key]
		if !ok {
			return fmt.Errorf("missing expected archive digest for %s", key)
		}
		expectedArchiveTemplate := fmt.Sprintf("%s_#{version}_%s_%s.%s", policy.ProjectName, platform.GOOS, platform.GOARCH, platform.ArchiveFormat)
		expectedURL := fmt.Sprintf("%s/releases/download/v#{version}/%s", policy.SourceRepositoryURI(), expectedArchiveTemplate)
		actualDigest, ok := parsed[expectedURL]
		if !ok {
			return fmt.Errorf("homebrew cask is missing archive entry for %s (%s)", key, expectedURL)
		}
		if actualDigest != expectedDigest {
			return fmt.Errorf("homebrew cask sha256 for %s is %s (expected %s)", key, actualDigest, expectedDigest)
		}
	}
	return nil
}

// ParseHomebrewCaskVersion extracts the version string declared in a cask file.
func ParseHomebrewCaskVersion(caskData []byte) (string, bool) {
	match := caskVersionRegexp.FindStringSubmatch(string(caskData))
	if match == nil {
		return "", false
	}
	return match[1], true
}

// parseHomebrewCaskDigests pairs url/sha256 declarations inside each architecture block.
func parseHomebrewCaskDigests(content string) map[string]string {
	result := make(map[string]string)
	var blockURL, blockSHA string
	inArchBlock := false

	for line := range strings.SplitSeq(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "on_intel do" || trimmed == "on_arm do" {
			inArchBlock = true
			blockURL = ""
			blockSHA = ""
			continue
		}
		if inArchBlock && trimmed == "end" {
			if blockURL != "" && blockSHA != "" {
				result[blockURL] = blockSHA
			}
			inArchBlock = false
			blockURL = ""
			blockSHA = ""
			continue
		}
		if !inArchBlock {
			continue
		}
		if match := caskURLRegexp.FindStringSubmatch(trimmed); match != nil {
			blockURL = match[1]
		}
		if match := caskSHA256Regexp.FindStringSubmatch(trimmed); match != nil {
			blockSHA = match[1]
		}
	}
	return result
}

func computeStageDigest(manifest StageManifest) (string, error) {
	canonical := manifest
	canonical.StageDigest = ""

	type kv struct {
		Key   string `json:"k"`
		Value string `json:"v"`
	}
	toSorted := func(values map[string]string) []kv {
		keys := make([]string, 0, len(values))
		for k := range values {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]kv, 0, len(keys))
		for _, k := range keys {
			out = append(out, kv{Key: k, Value: values[k]})
		}
		return out
	}

	payload := struct {
		SchemaVersion         int    `json:"schema_version"`
		PolicySchemaVersion   int    `json:"policy_schema_version"`
		Repository            string `json:"repository"`
		Tag                   string `json:"tag"`
		ServerTag             string `json:"server_tag"`
		Version               string `json:"version"`
		Prerelease            bool   `json:"prerelease"`
		Commit                string `json:"commit"`
		Assets                []kv   `json:"assets"`
		Binaries              []kv   `json:"binaries"`
		ChecksumsSHA256       string `json:"checksums_sha256"`
		ChecksumsBundleSHA256 string `json:"checksums_bundle_sha256"`
		CaskFilename          string `json:"cask_filename"`
		CaskSHA256            string `json:"cask_sha256"`
		ChangelogFilename     string `json:"changelog_filename"`
		ChangelogSHA256       string `json:"changelog_sha256"`
	}{
		SchemaVersion:         canonical.SchemaVersion,
		PolicySchemaVersion:   canonical.PolicySchemaVersion,
		Repository:            canonical.Repository,
		Tag:                   canonical.Tag,
		ServerTag:             canonical.ServerTag,
		Version:               canonical.Version,
		Prerelease:            canonical.Prerelease,
		Commit:                canonical.Commit,
		Assets:                toSorted(canonical.Assets),
		Binaries:              toSorted(canonical.Binaries),
		ChecksumsSHA256:       canonical.ChecksumsSHA256,
		ChecksumsBundleSHA256: canonical.ChecksumsBundleSHA256,
		CaskFilename:          canonical.CaskFilename,
		CaskSHA256:            canonical.CaskSHA256,
		ChangelogFilename:     canonical.ChangelogFilename,
		ChangelogSHA256:       canonical.ChangelogSHA256,
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode stage digest payload: %w", err)
	}
	return SHA256Bytes(encoded), nil
}

func writeStageManifest(path string, manifest StageManifest) error {
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal stage manifest: %w", err)
	}
	encoded = append(encoded, '\n')
	return writeFileAtomic(path, encoded, 0o644)
}

func resolveGoReleaserPath(distDir, artifactPath string) string {
	if filepath.IsAbs(artifactPath) {
		return artifactPath
	}
	if _, err := os.Stat(artifactPath); err == nil {
		return artifactPath
	}
	trimmed := strings.TrimPrefix(filepath.ToSlash(artifactPath), "dist/")
	return filepath.Join(distDir, filepath.FromSlash(trimmed))
}

func copyFileAndHash(sourcePath, destinationPath string, mode os.FileMode) (string, error) {
	source, err := os.Open(sourcePath)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = source.Close()
	}()

	destination, err := os.OpenFile(destinationPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return "", err
	}
	if err := destination.Chmod(mode); err != nil {
		_ = destination.Close()
		_ = os.Remove(destinationPath)
		return "", err
	}
	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(destination, hasher), source); err != nil {
		_ = destination.Close()
		_ = os.Remove(destinationPath)
		return "", err
	}
	if err := destination.Sync(); err != nil {
		_ = destination.Close()
		_ = os.Remove(destinationPath)
		return "", err
	}
	if err := destination.Close(); err != nil {
		_ = os.Remove(destinationPath)
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

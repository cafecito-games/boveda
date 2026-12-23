// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CommandRunner executes external verification binaries (`cosign`, `gh`).
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout []byte, stderr []byte, err error)
}

// ExecCommandRunner runs real binaries found on PATH without shell interpolation.
type ExecCommandRunner struct{}

// Run executes name with args directly via os/exec.
func (ExecCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	binaryPath, err := exec.LookPath(name)
	if err != nil {
		return nil, nil, fmt.Errorf("required verification dependency %q not found on PATH: %w", name, err)
	}
	command := exec.CommandContext(ctx, binaryPath, args...)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err = command.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// VerifyPlatformOptions configures end-to-end verification and optional atomic
// installation for a single release platform from local staged/downloaded assets.
type VerifyPlatformOptions struct {
	Policy                   Policy
	AssetDir                 string
	Version                  string
	Commit                   string
	GOOS                     string
	GOARCH                   string
	InstallPath              string
	ReceiptPath              string
	ToolName                 string
	ArchiveAttestationBundle string
	BinaryAttestationBundle  string
	Runner                   CommandRunner
	Now                      func() time.Time
}

// VerifyPlatform executes the full fail-closed verification sequence:
//  1. Verify checksums.txt signature via cosign + Fulcio X.509 commit/repo/issuer check.
//  2. Strictly parse and validate all 18 expected subjects in checksums.txt.
//  3. Verify archive and SBOM SHA-256 digests and SPDX 2.3 JSON content.
//  4. Verify archive provenance attestation via gh attestation verify + JSON policy check.
//  5. Safely inspect and extract only the target binary into an isolated directory.
//  6. Verify extracted binary SHA-256 digest against checksums.txt.
//  7. Verify extracted binary provenance attestation via gh attestation verify + JSON policy check.
//  8. Optionally install atomically (preserving any prior binary on failure).
//  9. Emit a versioned verification receipt (cached diagnostics evidence only).
func VerifyPlatform(ctx context.Context, opts VerifyPlatformOptions) (Receipt, error) {
	if err := opts.Policy.Validate(); err != nil {
		return Receipt{}, err
	}
	parsedVersion, err := ParseReleaseVersion(opts.Version)
	if err != nil {
		return Receipt{}, err
	}
	if err := ValidateCommitSHA(opts.Commit); err != nil {
		return Receipt{}, err
	}
	platform, err := opts.Policy.LookupPlatform(opts.GOOS, opts.GOARCH)
	if err != nil {
		return Receipt{}, err
	}
	if strings.TrimSpace(opts.AssetDir) == "" {
		return Receipt{}, errors.New("asset_dir must not be empty")
	}

	runner := opts.Runner
	if runner == nil {
		runner = ExecCommandRunner{}
	}
	nowFunc := opts.Now
	if nowFunc == nil {
		nowFunc = time.Now
	}
	toolName := strings.TrimSpace(opts.ToolName)
	if toolName == "" {
		toolName = "boveda-releaseverify"
	}

	checksumsPath := filepath.Join(opts.AssetDir, opts.Policy.ChecksumsFilename)
	bundlePath := filepath.Join(opts.AssetDir, opts.Policy.ChecksumsBundleFilename)
	archiveName := opts.Policy.ArchiveName(parsedVersion.Version, platform)
	sbomName := opts.Policy.SBOMName(parsedVersion.Version, platform)
	rawBinarySubject := opts.Policy.RawBinarySubjectName(parsedVersion.Version, platform)
	archivePath := filepath.Join(opts.AssetDir, archiveName)
	sbomPath := filepath.Join(opts.AssetDir, sbomName)

	for _, requiredPath := range []string{checksumsPath, bundlePath, archivePath, sbomPath} {
		if _, err := os.Stat(requiredPath); err != nil {
			return Receipt{}, fmt.Errorf("missing required verification evidence %q: %w", filepath.Base(requiredPath), err)
		}
	}

	// Step 1: Verify checksums.txt signature via independently installed cosign.
	_, cosignStderr, err := runner.Run(ctx, "cosign",
		"verify-blob",
		"--bundle", bundlePath,
		"--certificate-oidc-issuer", opts.Policy.OIDCIssuer,
		"--certificate-identity-regexp", opts.Policy.CertificateIdentityRegexp,
		checksumsPath,
	)
	if err != nil {
		return Receipt{}, fmt.Errorf("cosign verify-blob failed for %s: %w (%s)", opts.Policy.ChecksumsFilename, err, strings.TrimSpace(string(cosignStderr)))
	}

	bundleClaims, err := ParseSigstoreBundleCertificate(bundlePath)
	if err != nil {
		return Receipt{}, fmt.Errorf("inspect Sigstore bundle certificate: %w", err)
	}
	if err := ValidateBundleClaims(bundleClaims, opts.Policy, opts.Commit); err != nil {
		return Receipt{}, fmt.Errorf("sigstore bundle certificate policy check failed: %w", err)
	}

	// Step 2: Parse and validate exact manifest entries.
	checksumsData, err := os.ReadFile(checksumsPath)
	if err != nil {
		return Receipt{}, fmt.Errorf("read checksums manifest: %w", err)
	}
	checksumsDigest := SHA256Bytes(checksumsData)
	manifestEntries, err := ParseChecksums(checksumsData)
	if err != nil {
		return Receipt{}, err
	}
	if err := ValidateChecksumsForVersion(manifestEntries, opts.Policy, parsedVersion.Version); err != nil {
		return Receipt{}, err
	}

	// Step 3: Verify archive and SBOM digests against signed manifest.
	actualArchiveDigest, err := SHA256File(archivePath)
	if err != nil {
		return Receipt{}, fmt.Errorf("hash archive %q: %w", archiveName, err)
	}
	if actualArchiveDigest != manifestEntries[archiveName] {
		return Receipt{}, fmt.Errorf("archive %q digest %s does not match signed manifest %s", archiveName, actualArchiveDigest, manifestEntries[archiveName])
	}

	sbomData, err := os.ReadFile(sbomPath)
	if err != nil {
		return Receipt{}, fmt.Errorf("read SBOM %q: %w", sbomName, err)
	}
	actualSBOMDigest := SHA256Bytes(sbomData)
	if actualSBOMDigest != manifestEntries[sbomName] {
		return Receipt{}, fmt.Errorf("SBOM %q digest %s does not match signed manifest %s", sbomName, actualSBOMDigest, manifestEntries[sbomName])
	}
	if err := ValidateBinarySBOM(sbomData, opts.Policy, parsedVersion.Version, platform, manifestEntries[rawBinarySubject]); err != nil {
		return Receipt{}, fmt.Errorf("SBOM %q validation failed: %w", sbomName, err)
	}

	// Step 4: Verify archive provenance attestation.
	if _, err := verifyAttestationWithGH(ctx, runner, archivePath, actualArchiveDigest, opts.Policy, opts.Commit, opts.ArchiveAttestationBundle); err != nil {
		return Receipt{}, fmt.Errorf("archive %q attestation verification failed: %w", archiveName, err)
	}

	// Step 5: Safely inspect and extract binary into isolated temp dir.
	extractWorkDir, err := os.MkdirTemp("", "boveda-verify-*")
	if err != nil {
		return Receipt{}, fmt.Errorf("create temp extraction dir: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(extractWorkDir)
	}()
	if err := os.Chmod(extractWorkDir, 0o700); err != nil {
		return Receipt{}, fmt.Errorf("chmod temp extraction dir: %w", err)
	}

	extractedBinaryPath := filepath.Join(extractWorkDir, platform.BinaryName)
	extractedBinaryDigest, err := InspectAndExtractBinary(archivePath, platform.ArchiveFormat, platform.BinaryName, extractedBinaryPath)
	if err != nil {
		return Receipt{}, fmt.Errorf("safe extraction of %q failed: %w", archiveName, err)
	}

	// Step 6: Verify extracted binary digest against uniquely named raw binary subject in checksums.txt.
	if extractedBinaryDigest != manifestEntries[rawBinarySubject] {
		return Receipt{}, fmt.Errorf("extracted binary %q digest %s does not match signed manifest %s (%s)", platform.BinaryName, extractedBinaryDigest, manifestEntries[rawBinarySubject], rawBinarySubject)
	}

	// Step 7: Verify extracted binary provenance attestation.
	if _, err := verifyAttestationWithGH(ctx, runner, extractedBinaryPath, extractedBinaryDigest, opts.Policy, opts.Commit, opts.BinaryAttestationBundle); err != nil {
		return Receipt{}, fmt.Errorf("extracted binary %q attestation verification failed: %w", rawBinarySubject, err)
	}

	// Step 8: Atomic install (only after all verification passes).
	installedPath := ""
	if strings.TrimSpace(opts.InstallPath) != "" {
		if err := installBinaryAtomic(extractedBinaryPath, opts.InstallPath, extractedBinaryDigest); err != nil {
			return Receipt{}, fmt.Errorf("atomic install to %q failed: %w", opts.InstallPath, err)
		}
		installedPath = opts.InstallPath
	}

	// Step 9: Emit versioned verification receipt (cached evidence only).
	receipt := Receipt{
		SchemaVersion:       opts.Policy.ReceiptSchemaVersion,
		EvidenceKind:        EvidenceKindCachedReceipt,
		PolicySchemaVersion: opts.Policy.SchemaVersion,
		Tool:                toolName,
		BinaryName:          platform.BinaryName,
		BinaryPath:          installedPath,
		BinarySHA256:        extractedBinaryDigest,
		ArchiveName:         archiveName,
		ArchiveSHA256:       actualArchiveDigest,
		SBOMName:            sbomName,
		SBOMSHA256:          actualSBOMDigest,
		ChecksumsSHA256:     checksumsDigest,
		OS:                  platform.GOOS,
		Arch:                platform.GOARCH,
		Repository:          opts.Policy.Repository,
		Workflow:            opts.Policy.ReleaseWorkflow,
		OIDCIssuer:          opts.Policy.OIDCIssuer,
		CertificateIdentity: bundleClaims.CertificateIdentity,
		Tag:                 parsedVersion.Tag,
		ServerTag:           parsedVersion.ServerTag,
		Version:             parsedVersion.Version,
		Commit:              opts.Commit,
		VerifiedAt:          nowFunc().UTC(),
	}
	if err := ValidateReceipt(receipt, opts.Policy); err != nil {
		return Receipt{}, fmt.Errorf("validate emitted receipt: %w", err)
	}
	if strings.TrimSpace(opts.ReceiptPath) != "" {
		if err := WriteReceiptAtomic(opts.ReceiptPath, receipt, opts.Policy); err != nil {
			return Receipt{}, fmt.Errorf("write verification receipt: %w", err)
		}
	}

	return receipt, nil
}

// VerifyStageOptions configures full pre-promotion verification of all six
// platforms in a staged release directory.
type VerifyStageOptions struct {
	Policy                   Policy
	StageDir                 string
	ExpectedStageDigest      string
	ArchiveAttestationBundle string
	BinaryAttestationBundle  string
	Runner                   CommandRunner
	Now                      func() time.Time
}

// VerifyAllStagedPlatforms validates stage-manifest.json, Homebrew cask digests,
// and runs full cryptographic + attestation verification for every platform in policy.
func VerifyAllStagedPlatforms(ctx context.Context, opts VerifyStageOptions) ([]Receipt, error) {
	manifest, err := VerifyStageIntegrity(opts.StageDir, opts.ExpectedStageDigest, opts.Policy)
	if err != nil {
		return nil, err
	}

	receipts := make([]Receipt, 0, len(opts.Policy.Platforms))
	for _, platform := range opts.Policy.Platforms {
		receipt, err := VerifyPlatform(ctx, VerifyPlatformOptions{
			Policy:                   opts.Policy,
			AssetDir:                 filepath.Join(opts.StageDir, "assets"),
			Version:                  manifest.Version,
			Commit:                   manifest.Commit,
			GOOS:                     platform.GOOS,
			GOARCH:                   platform.GOARCH,
			ToolName:                 "boveda-releasehelper-verify-stage",
			ArchiveAttestationBundle: opts.ArchiveAttestationBundle,
			BinaryAttestationBundle:  opts.BinaryAttestationBundle,
			Runner:                   opts.Runner,
			Now:                      opts.Now,
		})
		if err != nil {
			return nil, fmt.Errorf("verify staged platform %s/%s: %w", platform.GOOS, platform.GOARCH, err)
		}
		receipts = append(receipts, receipt)
	}
	return receipts, nil
}

func verifyAttestationWithGH(
	ctx context.Context,
	runner CommandRunner,
	artifactPath string,
	expectedDigest string,
	policy Policy,
	expectedCommit string,
	bundlePath string,
) (string, error) {
	args := []string{
		"attestation", "verify", artifactPath,
		"--repo", policy.Repository,
		"--signer-workflow", policy.ReleaseWorkflow,
		"--cert-oidc-issuer", policy.OIDCIssuer,
		"--source-digest", expectedCommit,
		"--predicate-type", policy.AttestationPredicateType,
		"--deny-self-hosted-runners",
		"--format", "json",
	}
	if strings.TrimSpace(bundlePath) != "" {
		args = append(args, "--bundle", bundlePath)
	}

	stdout, stderr, err := runner.Run(ctx, "gh", args...)
	if err != nil {
		return "", fmt.Errorf("gh attestation verify failed: %w (%s)", err, strings.TrimSpace(string(stderr)))
	}
	return ValidateGHAttestationJSON(stdout, policy, expectedCommit, expectedDigest)
}

func installBinaryAtomic(sourcePath, destinationPath, expectedSHA256 string) error {
	destinationDir := filepath.Dir(destinationPath)
	if err := os.MkdirAll(destinationDir, 0o755); err != nil {
		return fmt.Errorf("create install directory %q: %w", destinationDir, err)
	}

	tempFile, err := os.CreateTemp(destinationDir, ".boveda-install-*")
	if err != nil {
		return fmt.Errorf("create temp install file in %q: %w", destinationDir, err)
	}
	tempPath := tempFile.Name()
	_ = tempFile.Close()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()

	copiedDigest, err := copyFileAndHash(sourcePath, tempPath, 0o755)
	if err != nil {
		return fmt.Errorf("stage install binary: %w", err)
	}
	if copiedDigest != expectedSHA256 {
		return fmt.Errorf("staged install binary digest %s does not match verified digest %s", copiedDigest, expectedSHA256)
	}
	if err := os.Chmod(tempPath, 0o755); err != nil {
		return fmt.Errorf("chmod staged install binary: %w", err)
	}

	if err := os.Rename(tempPath, destinationPath); err != nil {
		return fmt.Errorf("atomically replace %q: %w", destinationPath, err)
	}
	cleanup = false
	return nil
}

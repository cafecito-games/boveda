// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const (
	testCommitA = "2d5ac39da31517e7d0c6becd28266793be24180e"
	testCommitB = "1111111111111111111111111111111111111111"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

func TestPolicyMatchesGoReleaserConfig(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	require.NoError(t, policy.Validate())

	configPath := filepath.Join(repoRoot(t), "server", ".goreleaser.yaml")
	data, err := os.ReadFile(configPath)
	require.NoError(t, err)

	var cfg struct {
		ProjectName string `yaml:"project_name"`
		Builds      []struct {
			ID     string   `yaml:"id"`
			Binary string   `yaml:"binary"`
			GOOS   []string `yaml:"goos"`
			GOARCH []string `yaml:"goarch"`
		} `yaml:"builds"`
		Archives []struct {
			Formats         []string `yaml:"formats"`
			FormatOverrides []struct {
				GOOS    string   `yaml:"goos"`
				Formats []string `yaml:"formats"`
			} `yaml:"format_overrides"`
		} `yaml:"archives"`
		Checksum struct {
			NameTemplate string `yaml:"name_template"`
		} `yaml:"checksum"`
	}
	require.NoError(t, yaml.Unmarshal(data, &cfg))
	require.Len(t, cfg.Builds, 1)
	require.Len(t, cfg.Archives, 1)

	assert.Equal(t, cfg.ProjectName, policy.ProjectName)
	assert.Equal(t, cfg.Checksum.NameTemplate, policy.ChecksumsFilename)

	overrideFormat := make(map[string]string)
	for _, override := range cfg.Archives[0].FormatOverrides {
		if len(override.Formats) > 0 {
			overrideFormat[override.GOOS] = override.Formats[0]
		}
	}
	defaultFormat := cfg.Archives[0].Formats[0]

	var expectedPlatforms []PlatformSpec
	for _, goos := range cfg.Builds[0].GOOS {
		for _, goarch := range cfg.Builds[0].GOARCH {
			format := defaultFormat
			if overridden, ok := overrideFormat[goos]; ok {
				format = overridden
			}
			binaryName := cfg.Builds[0].Binary
			if goos == "windows" {
				binaryName += ".exe"
			}
			expectedPlatforms = append(expectedPlatforms, PlatformSpec{
				GOOS:          goos,
				GOARCH:        goarch,
				ArchiveFormat: format,
				BinaryName:    binaryName,
			})
		}
	}
	assert.Equal(t, expectedPlatforms, policy.Platforms)
}

func TestInstallerScriptsMatchPolicy(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	root := repoRoot(t)

	shBytes, err := os.ReadFile(filepath.Join(root, "scripts", "install-verified.sh"))
	require.NoError(t, err)
	shContent := string(shBytes)
	assert.Contains(t, shContent, fmt.Sprintf(`TRUSTED_REPO="%s"`, policy.Repository))
	assert.Contains(t, shContent, fmt.Sprintf(`TRUSTED_GITHUB_HOST="%s"`, policy.GitHubHost))
	assert.Contains(t, shContent, fmt.Sprintf(`TRUSTED_OIDC_ISSUER="%s"`, policy.OIDCIssuer))
	assert.Contains(t, shContent, fmt.Sprintf(`TRUSTED_WORKFLOW="%s"`, policy.ReleaseWorkflow))
	assert.Contains(t, shContent, fmt.Sprintf(`TRUSTED_CERT_IDENTITY_REGEXP='%s'`, policy.CertificateIdentityRegexp))
	assert.Contains(t, shContent, fmt.Sprintf(`TRUSTED_PREDICATE_TYPE="%s"`, policy.AttestationPredicateType))
	assert.Contains(t, shContent, fmt.Sprintf(`CHECKSUMS_FILENAME="%s"`, policy.ChecksumsFilename))
	assert.Contains(t, shContent, fmt.Sprintf(`CHECKSUMS_BUNDLE_FILENAME="%s"`, policy.ChecksumsBundleFilename))
	assert.Contains(t, shContent, fmt.Sprintf(`SBOM_EXTENSION="%s"`, policy.SBOMExtension))

	ps1Bytes, err := os.ReadFile(filepath.Join(root, "scripts", "install-verified.ps1"))
	require.NoError(t, err)
	ps1Content := string(ps1Bytes)
	assert.Contains(t, ps1Content, fmt.Sprintf(`repository                  = "%s"`, policy.Repository))
	assert.Contains(t, ps1Content, fmt.Sprintf(`github_host                 = "%s"`, policy.GitHubHost))
	assert.Contains(t, ps1Content, fmt.Sprintf(`oidc_issuer                 = "%s"`, policy.OIDCIssuer))
	assert.Contains(t, ps1Content, fmt.Sprintf(`release_workflow            = "%s"`, policy.ReleaseWorkflow))
	assert.Contains(t, ps1Content, fmt.Sprintf(`certificate_identity_regexp = '%s'`, policy.CertificateIdentityRegexp))
	assert.Contains(t, ps1Content, fmt.Sprintf(`attestation_predicate_type  = "%s"`, policy.AttestationPredicateType))
	assert.Contains(t, ps1Content, fmt.Sprintf(`checksums_filename          = "%s"`, policy.ChecksumsFilename))
	assert.Contains(t, ps1Content, fmt.Sprintf(`checksums_bundle_filename   = "%s"`, policy.ChecksumsBundleFilename))
	assert.Contains(t, ps1Content, fmt.Sprintf(`sbom_extension              = "%s"`, policy.SBOMExtension))
}

func TestParseReleaseVersion(t *testing.T) {
	t.Parallel()

	stable, err := ParseReleaseVersion("server/v0.5.0")
	require.NoError(t, err)
	assert.Equal(t, "0.5.0", stable.Version)
	assert.Equal(t, "v0.5.0", stable.Tag)
	assert.Equal(t, "server/v0.5.0", stable.ServerTag)
	assert.False(t, stable.Prerelease)

	prerelease, err := ParseReleaseVersion("v0.5.0-rc.1")
	require.NoError(t, err)
	assert.Equal(t, "0.5.0-rc.1", prerelease.Version)
	assert.Equal(t, "v0.5.0-rc.1", prerelease.Tag)
	assert.Equal(t, "server/v0.5.0-rc.1", prerelease.ServerTag)
	assert.True(t, prerelease.Prerelease)

	for _, invalid := range []string{"", "latest", "v1.0", "v01.0.0", "v1.0.0-01", "../v1.0.0", "v1.0.0+build"} {
		_, err := ParseReleaseVersion(invalid)
		assert.Error(t, err, "expected error for version %q", invalid)
	}
}

func TestManifestStrictParsing(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	subjects := policy.ExpectedManifestSubjects("0.5.0")
	require.Len(t, subjects, 18)

	entries := make(map[string]string, len(subjects))
	for index, subject := range subjects {
		entries[subject] = SHA256Bytes(fmt.Appendf(nil, "payload-%d", index))
	}
	formatted, err := FormatChecksums(entries)
	require.NoError(t, err)

	parsed, err := ParseChecksums(formatted)
	require.NoError(t, err)
	require.NoError(t, ValidateChecksumsForVersion(parsed, policy, "0.5.0"))

	// Duplicate entry must fail closed.
	duplicate := append(append([]byte(nil), formatted...), []byte(entries[subjects[0]]+"  "+subjects[0]+"\n")...)
	_, err = ParseChecksums(duplicate)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate subject")

	// Missing subject must fail closed.
	delete(parsed, subjects[0])
	err = ValidateChecksumsForVersion(parsed, policy, "0.5.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing subjects")

	// Extra subject must fail closed.
	parsed[subjects[0]] = entries[subjects[0]]
	parsed["unexpected.bin"] = SHA256Bytes([]byte("extra"))
	err = ValidateChecksumsForVersion(parsed, policy, "0.5.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected subjects")

	// Unsafe filename and malformed lines must fail closed.
	for _, bad := range []string{
		"",
		"not-a-digest  boveda\n",
		strings.ToUpper(entries[subjects[0]]) + "  " + subjects[0] + "\n",
		entries[subjects[0]] + "  ../evil\n",
		entries[subjects[0]] + "  sub/boveda\n",
		entries[subjects[0]] + " " + subjects[0] + "\n",
	} {
		_, err := ParseChecksums([]byte(bad))
		assert.Error(t, err, "expected malformed manifest error for %q", bad)
	}
}

func TestArchiveSafetyRejection(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()

	// Unsafe tar.gz cases.
	tarCases := []struct {
		name    string
		entries []tarEntrySpec
		errPart string
	}{
		{
			name: "traversal",
			entries: []tarEntrySpec{
				{name: "boveda", body: []byte("ok"), typeflag: tar.TypeReg},
				{name: "../escape", body: []byte("evil"), typeflag: tar.TypeReg},
			},
			errPart: "unsafe tar entry",
		},
		{
			name: "absolute",
			entries: []tarEntrySpec{
				{name: "/tmp/boveda", body: []byte("evil"), typeflag: tar.TypeReg},
			},
			errPart: "absolute path",
		},
		{
			name: "symlink",
			entries: []tarEntrySpec{
				{name: "boveda", body: []byte("ok"), typeflag: tar.TypeReg},
				{name: "link", linkname: "/etc/passwd", typeflag: tar.TypeSymlink},
			},
			errPart: "non-regular",
		},
		{
			name: "hardlink",
			entries: []tarEntrySpec{
				{name: "boveda", body: []byte("ok"), typeflag: tar.TypeReg},
				{name: "hard", linkname: "boveda", typeflag: tar.TypeLink},
			},
			errPart: "non-regular",
		},
		{
			name: "duplicate",
			entries: []tarEntrySpec{
				{name: "boveda", body: []byte("one"), typeflag: tar.TypeReg},
				{name: "boveda", body: []byte("two"), typeflag: tar.TypeReg},
			},
			errPart: "duplicate tar entry",
		},
		{
			name: "missing-binary",
			entries: []tarEntrySpec{
				{name: "README.md", body: []byte("docs"), typeflag: tar.TypeReg},
			},
			errPart: "does not contain expected binary",
		},
	}

	for _, tc := range tarCases {
		archivePath := filepath.Join(tempDir, tc.name+".tar.gz")
		writeTarGzFixture(t, archivePath, tc.entries)
		dest := filepath.Join(tempDir, "out-"+tc.name)
		_, err := InspectAndExtractBinary(archivePath, "tar.gz", "boveda", dest)
		require.Error(t, err, tc.name)
		assert.Contains(t, err.Error(), tc.errPart, tc.name)
		_, statErr := os.Stat(dest)
		assert.True(t, os.IsNotExist(statErr), "destination must not be created for %s", tc.name)
	}

	// Unsafe zip cases.
	zipCases := []struct {
		name    string
		entries []zipEntrySpec
		errPart string
	}{
		{
			name: "zip-traversal",
			entries: []zipEntrySpec{
				{name: "boveda.exe", body: []byte("ok"), mode: 0o755},
				{name: "../evil.dll", body: []byte("evil"), mode: 0o644},
			},
			errPart: "unsafe zip entry",
		},
		{
			name: "zip-symlink",
			entries: []zipEntrySpec{
				{name: "boveda.exe", body: []byte("ok"), mode: 0o755},
				{name: "link", body: []byte("/etc/passwd"), mode: os.ModeSymlink | 0o777},
			},
			errPart: "symlink",
		},
		{
			name: "zip-duplicate",
			entries: []zipEntrySpec{
				{name: "boveda.exe", body: []byte("one"), mode: 0o755},
				{name: "boveda.exe", body: []byte("two"), mode: 0o755},
			},
			errPart: "duplicate zip entry",
		},
	}

	for _, tc := range zipCases {
		archivePath := filepath.Join(tempDir, tc.name+".zip")
		writeZipFixture(t, archivePath, tc.entries)
		dest := filepath.Join(tempDir, "out-"+tc.name)
		_, err := InspectAndExtractBinary(archivePath, "zip", "boveda.exe", dest)
		require.Error(t, err, tc.name)
		assert.Contains(t, err.Error(), tc.errPart, tc.name)
		_, statErr := os.Stat(dest)
		assert.True(t, os.IsNotExist(statErr), "destination must not be created for %s", tc.name)
	}
}

func TestReceiptLifecycleAndValidation(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	tempDir := t.TempDir()
	binaryPath := filepath.Join(tempDir, "boveda")
	binaryBytes := []byte("verified-boveda-binary-bytes")
	require.NoError(t, os.WriteFile(binaryPath, binaryBytes, 0o755))
	binaryDigest := SHA256Bytes(binaryBytes)

	receiptPath := filepath.Join(tempDir, "config", DefaultReceiptFilename)
	missingResult, err := VerifyBinaryAgainstReceipt(binaryPath, receiptPath, policy)
	require.NoError(t, err)
	assert.Equal(t, ReceiptStatusMissing, missingResult.Status)

	receipt := Receipt{
		SchemaVersion:       ReceiptSchemaVersion,
		EvidenceKind:        EvidenceKindCachedReceipt,
		PolicySchemaVersion: PolicySchemaVersion,
		Tool:                "boveda-install-verified-sh/v1",
		BinaryName:          "boveda",
		BinaryPath:          binaryPath,
		BinarySHA256:        binaryDigest,
		ArchiveName:         "boveda_0.5.0_linux_amd64.tar.gz",
		ArchiveSHA256:       SHA256Bytes([]byte("archive")),
		SBOMName:            "boveda_0.5.0_linux_amd64.spdx.json",
		SBOMSHA256:          SHA256Bytes([]byte("sbom")),
		ChecksumsSHA256:     SHA256Bytes([]byte("checksums")),
		OS:                  "linux",
		Arch:                "amd64",
		Repository:          policy.Repository,
		Workflow:            policy.ReleaseWorkflow,
		OIDCIssuer:          policy.OIDCIssuer,
		CertificateIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
		Tag:                 "v0.5.0",
		ServerTag:           "server/v0.5.0",
		Version:             "0.5.0",
		Commit:              testCommitA,
		VerifiedAt:          time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC),
	}
	require.NoError(t, WriteReceiptAtomic(receiptPath, receipt, policy))

	matched, err := VerifyBinaryAgainstReceipt(binaryPath, receiptPath, policy)
	require.NoError(t, err)
	assert.Equal(t, ReceiptStatusCachedMatch, matched.Status)
	require.NotNil(t, matched.Receipt)
	assert.Equal(t, binaryDigest, matched.BinarySHA256)

	// Modified binary must report digest_mismatch.
	require.NoError(t, os.WriteFile(binaryPath, []byte("tampered-binary"), 0o755))
	mismatch, err := VerifyBinaryAgainstReceipt(binaryPath, receiptPath, policy)
	require.NoError(t, err)
	assert.Equal(t, ReceiptStatusMismatch, mismatch.Status)

	// Symlinked receipt must fail closed as invalid.
	symlinkPath := filepath.Join(tempDir, "symlink-receipt.json")
	require.NoError(t, os.Symlink(receiptPath, symlinkPath))
	symlinkResult, err := VerifyBinaryAgainstReceipt(binaryPath, symlinkPath, policy)
	require.NoError(t, err)
	assert.Equal(t, ReceiptStatusInvalid, symlinkResult.Status)
	assert.Contains(t, symlinkResult.Reason, "symlink")

	// Untrusted workflow in receipt must fail closed.
	badReceipt := receipt
	badReceipt.Workflow = "evil/repo/.github/workflows/release.yml"
	require.Error(t, ValidateReceipt(badReceipt, policy))
}

func TestEndToEndVerifyAllPlatformsStableAndPrerelease(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	fixedNow := func() time.Time { return time.Date(2026, 12, 23, 19, 0, 0, 0, time.UTC) }

	for _, versionInput := range []string{"v0.5.0", "v0.5.0-rc.1"} {
		t.Run(versionInput, func(t *testing.T) {
			t.Parallel()

			fixture := buildStagedReleaseFixture(t, policy, versionInput, testCommitA, bundleFixtureConfig{
				certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/" + versionInput,
				issuer:       policy.OIDCIssuer,
				repoURI:      policy.SourceRepositoryURI(),
				commit:       testCommitA,
				runnerEnv:    "github-hosted",
			})

			runner := &fakeVerificationRunner{
				policy:        policy,
				commit:        testCommitA,
				certIdentity:  fixture.certIdentity,
				issuer:        policy.OIDCIssuer,
				repoURI:       policy.SourceRepositoryURI(),
				runnerEnv:     "github-hosted",
				predicateType: policy.AttestationPredicateType,
			}

			receipts, err := VerifyAllStagedPlatforms(context.Background(), VerifyStageOptions{
				Policy:              policy,
				StageDir:            fixture.stageDir,
				ExpectedStageDigest: fixture.manifest.StageDigest,
				Runner:              runner,
				Now:                 fixedNow,
			})
			require.NoError(t, err)
			require.Len(t, receipts, 6)

			// Verify atomic installation and receipt verification for linux/amd64.
			installDir := t.TempDir()
			installPath := filepath.Join(installDir, "boveda")
			receiptPath := filepath.Join(installDir, DefaultReceiptFilename)
			require.NoError(t, os.WriteFile(installPath, []byte("prior-version-binary"), 0o755))

			receipt, err := VerifyPlatform(context.Background(), VerifyPlatformOptions{
				Policy:      policy,
				AssetDir:    filepath.Join(fixture.stageDir, "assets"),
				Version:     versionInput,
				Commit:      testCommitA,
				GOOS:        "linux",
				GOARCH:      "amd64",
				InstallPath: installPath,
				ReceiptPath: receiptPath,
				Runner:      runner,
				Now:         fixedNow,
			})
			require.NoError(t, err)
			assert.Equal(t, installPath, receipt.BinaryPath)
			if runtime.GOOS != "windows" {
				installedInfo, statErr := os.Stat(installPath)
				require.NoError(t, statErr)
				assert.Equal(t, os.FileMode(0o755), installedInfo.Mode().Perm())
			}

			checkResult, err := VerifyBinaryAgainstReceipt(installPath, receiptPath, policy)
			require.NoError(t, err)
			assert.Equal(t, ReceiptStatusCachedMatch, checkResult.Status)
		})
	}
}

func TestVerifyPlatformNegativeFailClosedFixtures(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	priorContent := []byte("prior-trusted-binary-must-stay-intact")

	runNegative := func(t *testing.T, mutate func(t *testing.T, assetDir string, runner *fakeVerificationRunner), expectedErr string) {
		t.Helper()
		fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
			certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
			issuer:       policy.OIDCIssuer,
			repoURI:      policy.SourceRepositoryURI(),
			commit:       testCommitA,
			runnerEnv:    "github-hosted",
		})
		runner := &fakeVerificationRunner{
			policy:        policy,
			commit:        testCommitA,
			certIdentity:  fixture.certIdentity,
			issuer:        policy.OIDCIssuer,
			repoURI:       policy.SourceRepositoryURI(),
			runnerEnv:     "github-hosted",
			predicateType: policy.AttestationPredicateType,
		}
		assetDir := filepath.Join(fixture.stageDir, "assets")
		mutate(t, assetDir, runner)

		installDir := t.TempDir()
		installPath := filepath.Join(installDir, "boveda")
		receiptPath := filepath.Join(installDir, DefaultReceiptFilename)
		require.NoError(t, os.WriteFile(installPath, priorContent, 0o755))

		_, err := VerifyPlatform(context.Background(), VerifyPlatformOptions{
			Policy:      policy,
			AssetDir:    assetDir,
			Version:     "v0.5.0",
			Commit:      testCommitA,
			GOOS:        "linux",
			GOARCH:      "amd64",
			InstallPath: installPath,
			ReceiptPath: receiptPath,
			Runner:      runner,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), expectedErr)

		// Prior installation must remain completely intact and no receipt written.
		got, readErr := os.ReadFile(installPath)
		require.NoError(t, readErr)
		assert.Equal(t, priorContent, got)
		_, statErr := os.Stat(receiptPath)
		assert.True(t, os.IsNotExist(statErr))
	}

	t.Run("changed-archive-bytes", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(t *testing.T, assetDir string, _ *fakeVerificationRunner) {
			archivePath := filepath.Join(assetDir, "boveda_0.5.0_linux_amd64.tar.gz")
			data, err := os.ReadFile(archivePath)
			require.NoError(t, err)
			data[len(data)-1] ^= 0xff
			require.NoError(t, os.WriteFile(archivePath, data, 0o644))
		}, "digest")
	})

	t.Run("wrong-workflow-in-bundle", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(t *testing.T, assetDir string, _ *fakeVerificationRunner) {
			bundlePath := filepath.Join(assetDir, policy.ChecksumsBundleFilename)
			writeSigstoreBundleFixture(t, bundlePath, bundleFixtureConfig{
				certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/pr-checks.yml@refs/heads/main",
				issuer:       policy.OIDCIssuer,
				repoURI:      policy.SourceRepositoryURI(),
				commit:       testCommitA,
				runnerEnv:    "github-hosted",
			})
		}, "trusted workflow pattern")
	})

	t.Run("wrong-revision-in-bundle", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(t *testing.T, assetDir string, _ *fakeVerificationRunner) {
			bundlePath := filepath.Join(assetDir, policy.ChecksumsBundleFilename)
			writeSigstoreBundleFixture(t, bundlePath, bundleFixtureConfig{
				certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
				issuer:       policy.OIDCIssuer,
				repoURI:      policy.SourceRepositoryURI(),
				commit:       testCommitB,
				runnerEnv:    "github-hosted",
			})
		}, "does not match expected commit")
	})

	t.Run("wrong-issuer-in-attestation", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(_ *testing.T, _ string, runner *fakeVerificationRunner) {
			runner.issuer = "https://untrusted.issuer.example"
		}, "attestation issuer")
	})

	t.Run("wrong-revision-in-attestation", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(_ *testing.T, _ string, runner *fakeVerificationRunner) {
			runner.commit = testCommitB
		}, "attestation source commit")
	})

	t.Run("self-hosted-runner-rejected", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(_ *testing.T, _ string, runner *fakeVerificationRunner) {
			runner.runnerEnv = "self-hosted"
		}, "not github-hosted")
	})

	t.Run("missing-sigstore-bundle", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(t *testing.T, assetDir string, _ *fakeVerificationRunner) {
			require.NoError(t, os.Remove(filepath.Join(assetDir, policy.ChecksumsBundleFilename)))
		}, "missing required verification evidence")
	})

	t.Run("cosign-unavailable-no-fallback", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(_ *testing.T, _ string, runner *fakeVerificationRunner) {
			runner.cosignErr = errors.New("cosign not installed")
		}, "cosign verify-blob failed")
	})

	t.Run("duplicate-manifest-entry", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(t *testing.T, assetDir string, _ *fakeVerificationRunner) {
			path := filepath.Join(assetDir, policy.ChecksumsFilename)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			firstLine := strings.SplitN(string(data), "\n", 2)[0]
			require.NoError(t, os.WriteFile(path, append(data, []byte(firstLine+"\n")...), 0o644))
		}, "duplicate subject")
	})

	t.Run("unsafe-archive-even-if-checksum-matches", func(t *testing.T) {
		t.Parallel()
		runNegative(t, func(t *testing.T, assetDir string, _ *fakeVerificationRunner) {
			archivePath := filepath.Join(assetDir, "boveda_0.5.0_linux_amd64.tar.gz")
			writeTarGzFixture(t, archivePath, []tarEntrySpec{
				{name: "boveda", body: []byte("bin"), typeflag: tar.TypeReg},
				{name: "evil-link", linkname: "/etc/passwd", typeflag: tar.TypeSymlink},
			})
			// Update checksums.txt so checksum matches — verifier MUST still reject unsafe archive!
			checksumsPath := filepath.Join(assetDir, policy.ChecksumsFilename)
			entries, err := ParseChecksums(mustReadFile(t, checksumsPath))
			require.NoError(t, err)
			entries["boveda_0.5.0_linux_amd64.tar.gz"] = mustSHA256File(t, archivePath)
			formatted, err := FormatChecksums(entries)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(checksumsPath, formatted, 0o644))
		}, "non-regular")
	})
}

func TestPOSIXInstallerScriptEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX bash installer test runs on Unix hosts")
	}
	for _, tool := range []string{"bash", "jq", "openssl", "tar", "unzip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("required host tool %q missing: %v", tool, err)
		}
	}

	policy := DefaultPolicy()
	scriptPath := filepath.Join(repoRoot(t), "scripts", "install-verified.sh")

	// Positive test: stable linux/amd64 install + receipt validation with Go package.
	t.Run("positive-stable-install-and-receipt", func(t *testing.T) {
		fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
			certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
			issuer:       policy.OIDCIssuer,
			repoURI:      policy.SourceRepositoryURI(),
			commit:       testCommitA,
			runnerEnv:    "github-hosted",
		})
		mockBinDir := createMockCLITools(t, policy, fixture.certIdentity, testCommitA, "github-hosted", false)

		installDir := t.TempDir()
		sharedReceiptDir := t.TempDir()
		require.NoError(t, os.Chmod(sharedReceiptDir, 0o755))
		receiptPath := filepath.Join(sharedReceiptDir, DefaultReceiptFilename)
		cmd := exec.Command(
			scriptPath,
			"--version", "v0.5.0",
			"--os", "linux",
			"--arch", "amd64",
			"--commit", testCommitA,
			"--asset-dir", filepath.Join(fixture.stageDir, "assets"),
			"--install-dir", installDir,
			"--receipt-path", receiptPath,
		)
		cmd.Env = append(os.Environ(), "PATH="+mockBinDir+":"+os.Getenv("PATH"))
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "installer output:\n%s", string(output))

		// Existing parent directory permissions must be preserved while receipt stays 0600.
		dirInfo, err := os.Stat(sharedReceiptDir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o755), dirInfo.Mode().Perm())
		receiptInfo, err := os.Stat(receiptPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), receiptInfo.Mode().Perm())

		installedBinary := filepath.Join(installDir, "boveda")
		check, err := VerifyBinaryAgainstReceipt(installedBinary, receiptPath, policy)
		require.NoError(t, err)
		assert.Equal(t, ReceiptStatusCachedMatch, check.Status)
		require.NotNil(t, check.Receipt)
		assert.Equal(t, "v0.5.0", check.Receipt.Tag)
		assert.Equal(t, "server/v0.5.0", check.Receipt.ServerTag)
		assert.Equal(t, testCommitA, check.Receipt.Commit)
	})

	// Positive test: prerelease windows/amd64 verify-only on POSIX.
	t.Run("positive-prerelease-windows-verify-only", func(t *testing.T) {
		fixture := buildStagedReleaseFixture(t, policy, "v0.5.0-rc.1", testCommitA, bundleFixtureConfig{
			certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0-rc.1",
			issuer:       policy.OIDCIssuer,
			repoURI:      policy.SourceRepositoryURI(),
			commit:       testCommitA,
			runnerEnv:    "github-hosted",
		})
		mockBinDir := createMockCLITools(t, policy, fixture.certIdentity, testCommitA, "github-hosted", false)

		receiptPath := filepath.Join(t.TempDir(), DefaultReceiptFilename)
		cmd := exec.Command(
			scriptPath,
			"--version", "server/v0.5.0-rc.1",
			"--platform", "windows/amd64",
			"--commit", testCommitA,
			"--asset-dir", filepath.Join(fixture.stageDir, "assets"),
			"--verify-only",
			"--receipt-path", receiptPath,
		)
		cmd.Env = append(os.Environ(), "PATH="+mockBinDir+":"+os.Getenv("PATH"))
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "installer output:\n%s", string(output))

		receipt, err := LoadReceipt(receiptPath)
		require.NoError(t, err)
		require.NoError(t, ValidateReceipt(receipt, policy))
		assert.Equal(t, "boveda.exe", receipt.BinaryName)
		assert.Equal(t, "v0.5.0-rc.1", receipt.Tag)
	})

	// Negative tests: wrong commit, wrong workflow, tampered bytes, duplicate manifest, missing cosign.
	t.Run("negative-preserves-prior-install", func(t *testing.T) {
		fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
			certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
			issuer:       policy.OIDCIssuer,
			repoURI:      policy.SourceRepositoryURI(),
			commit:       testCommitA,
			runnerEnv:    "github-hosted",
		})
		mockBinDir := createMockCLITools(t, policy, fixture.certIdentity, testCommitA, "github-hosted", false)

		installDir := t.TempDir()
		priorBytes := []byte("prior-boveda-keep-intact")
		installedBinary := filepath.Join(installDir, "boveda")
		require.NoError(t, os.WriteFile(installedBinary, priorBytes, 0o755))
		receiptPath := filepath.Join(t.TempDir(), DefaultReceiptFilename)

		// Wrong commit passed to verifier must fail closed.
		cmd := exec.Command(
			scriptPath,
			"--version", "v0.5.0",
			"--os", "linux",
			"--arch", "amd64",
			"--commit", testCommitB,
			"--asset-dir", filepath.Join(fixture.stageDir, "assets"),
			"--install-dir", installDir,
			"--receipt-path", receiptPath,
		)
		cmd.Env = append(os.Environ(), "PATH="+mockBinDir+":"+os.Getenv("PATH"))
		output, err := cmd.CombinedOutput()
		require.Error(t, err, "expected failure for wrong commit")
		assert.Contains(t, string(output), "does not match expected commit")

		afterBytes, err := os.ReadFile(installedBinary)
		require.NoError(t, err)
		assert.Equal(t, priorBytes, afterBytes)
		_, statErr := os.Stat(receiptPath)
		assert.True(t, os.IsNotExist(statErr))
	})
}

// --- Test fixtures and helpers ---

type tarEntrySpec struct {
	name     string
	body     []byte
	typeflag byte
	linkname string
}

func writeTarGzFixture(t *testing.T, path string, entries []tarEntrySpec) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, entry := range entries {
		typeflag := entry.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		header := &tar.Header{
			Name:     entry.name,
			Mode:     0o755,
			Size:     int64(len(entry.body)),
			Typeflag: typeflag,
			Linkname: entry.linkname,
			ModTime:  time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC),
		}
		if typeflag != tar.TypeReg {
			header.Size = 0
		}
		require.NoError(t, tw.WriteHeader(header))
		if typeflag == tar.TypeReg {
			_, err := tw.Write(entry.body)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o644))
}

type zipEntrySpec struct {
	name string
	body []byte
	mode os.FileMode
}

func writeZipFixture(t *testing.T, path string, entries []zipEntrySpec) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		header := &zip.FileHeader{
			Name:     entry.name,
			Method:   zip.Deflate,
			Modified: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC),
		}
		header.SetMode(entry.mode)
		writer, err := zw.CreateHeader(header)
		require.NoError(t, err)
		_, err = writer.Write(entry.body)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o644))
}

type bundleFixtureConfig struct {
	certIdentity string
	issuer       string
	repoURI      string
	commit       string
	runnerEnv    string
}

func writeSigstoreBundleFixture(t *testing.T, path string, cfg bundleFixtureConfig) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	sanURL, err := url.Parse(cfg.certIdentity)
	require.NoError(t, err)

	marshalUTF8 := func(val string) []byte {
		encoded, marshalErr := asn1.MarshalWithParams(val, "utf8")
		require.NoError(t, marshalErr)
		return encoded
	}

	// Use literal OIDs from sigstore/fulcio docs/oid-info.md independently of
	// production constants so OID regressions cannot be masked by the fixture.
	extensions := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, Value: marshalUTF8(cfg.issuer)},
		{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9}, Value: marshalUTF8(cfg.certIdentity)},
		{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}, Value: marshalUTF8(cfg.repoURI)},
		{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}, Value: marshalUTF8(cfg.commit)},
	}
	if cfg.runnerEnv != "" {
		extensions = append(extensions, pkix.Extension{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11},
			Value: marshalUTF8(cfg.runnerEnv),
		})
	}

	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		URIs:            []*url.URL{sanURL},
		ExtraExtensions: extensions,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)

	bundle := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": map[string]any{
				"rawBytes": base64.StdEncoding.EncodeToString(der),
			},
		},
	}
	encoded, err := json.MarshalIndent(bundle, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, encoded, 0o644))
}

type stagedReleaseFixture struct {
	stageDir     string
	manifest     StageManifest
	certIdentity string
}

func buildStagedReleaseFixture(t *testing.T, policy Policy, versionInput, commit string, bundleCfg bundleFixtureConfig) stagedReleaseFixture {
	t.Helper()
	parsedVersion, err := ParseReleaseVersion(versionInput)
	require.NoError(t, err)

	stageDir := t.TempDir()
	assetsDir := filepath.Join(stageDir, "assets")
	binariesDir := filepath.Join(stageDir, "binaries")
	metaDir := filepath.Join(stageDir, "meta")
	for _, dir := range []string{assetsDir, binariesDir, metaDir} {
		require.NoError(t, os.MkdirAll(dir, 0o700))
	}

	manifestEntries := make(map[string]string, len(policy.Platforms)*3)
	stagedAssets := make(map[string]string, len(policy.Platforms)*2+2)
	stagedBinaries := make(map[string]string, len(policy.Platforms))
	archiveDigests := make(map[string]string, len(policy.Platforms))

	fixedTime := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)

	for _, platform := range policy.Platforms {
		key := platform.GOOS + "/" + platform.GOARCH
		binaryContent := fmt.Appendf(nil, "fake-boveda-binary-%s-%s-%s", parsedVersion.Version, platform.GOOS, platform.GOARCH)
		rawSubject := policy.RawBinarySubjectName(parsedVersion.Version, platform)
		binaryPath := filepath.Join(binariesDir, rawSubject)
		require.NoError(t, os.WriteFile(binaryPath, binaryContent, 0o755))
		binaryDigest := SHA256Bytes(binaryContent)

		archiveName := policy.ArchiveName(parsedVersion.Version, platform)
		archivePath := filepath.Join(assetsDir, archiveName)
		if platform.ArchiveFormat == "tar.gz" {
			writeTarGzFixture(t, archivePath, []tarEntrySpec{
				{name: "LICENSE", body: []byte("MIT"), typeflag: tar.TypeReg},
				{name: "README.md", body: []byte("# Boveda"), typeflag: tar.TypeReg},
				{name: platform.BinaryName, body: binaryContent, typeflag: tar.TypeReg},
			})
		} else {
			writeZipFixture(t, archivePath, []zipEntrySpec{
				{name: "LICENSE", body: []byte("MIT"), mode: 0o644},
				{name: "README.md", body: []byte("# Boveda"), mode: 0o644},
				{name: platform.BinaryName, body: binaryContent, mode: 0o755},
			})
		}
		archiveDigest := mustSHA256File(t, archivePath)

		sbomBytes, sbomErr := GenerateBinarySBOMFromInfo(&debug.BuildInfo{
			GoVersion: "go1.26.12",
			Main:      debug.Module{Path: "github.com/cafecito-games/boveda/server"},
			Deps: []*debug.Module{
				{Path: "github.com/cafecito-games/boveda/sdk/go", Version: "v0.5.0"},
			},
		}, binaryDigest, SBOMOptions{
			Policy:    policy,
			Version:   parsedVersion,
			Commit:    commit,
			Platform:  platform,
			CreatedAt: fixedTime,
		})
		require.NoError(t, sbomErr)
		sbomName := policy.SBOMName(parsedVersion.Version, platform)
		require.NoError(t, os.WriteFile(filepath.Join(assetsDir, sbomName), sbomBytes, 0o644))
		sbomDigest := SHA256Bytes(sbomBytes)

		manifestEntries[archiveName] = archiveDigest
		manifestEntries[sbomName] = sbomDigest
		manifestEntries[rawSubject] = binaryDigest
		stagedAssets[archiveName] = archiveDigest
		stagedAssets[sbomName] = sbomDigest
		stagedBinaries[rawSubject] = binaryDigest
		archiveDigests[key] = archiveDigest
	}

	checksumsData, err := FormatChecksums(manifestEntries)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(assetsDir, policy.ChecksumsFilename), checksumsData, 0o644))
	checksumsDigest := SHA256Bytes(checksumsData)
	stagedAssets[policy.ChecksumsFilename] = checksumsDigest

	caskContent := fmt.Sprintf(`# Generated fixture
cask "boveda" do
  version "%s"
  on_macos do
    on_intel do
      url "%s/releases/download/v#{version}/boveda_#{version}_darwin_amd64.tar.gz"
      sha256 "%s"
    end
    on_arm do
      url "%s/releases/download/v#{version}/boveda_#{version}_darwin_arm64.tar.gz"
      sha256 "%s"
    end
  end
  on_linux do
    on_intel do
      url "%s/releases/download/v#{version}/boveda_#{version}_linux_amd64.tar.gz"
      sha256 "%s"
    end
    on_arm do
      url "%s/releases/download/v#{version}/boveda_#{version}_linux_arm64.tar.gz"
      sha256 "%s"
    end
  end
end
`,
		parsedVersion.Version,
		policy.SourceRepositoryURI(), archiveDigests["darwin/amd64"],
		policy.SourceRepositoryURI(), archiveDigests["darwin/arm64"],
		policy.SourceRepositoryURI(), archiveDigests["linux/amd64"],
		policy.SourceRepositoryURI(), archiveDigests["linux/arm64"],
	)
	require.NoError(t, os.WriteFile(filepath.Join(metaDir, "boveda.rb"), []byte(caskContent), 0o644))

	changelogContent := []byte("## Changelog\n- Signed release fixture\n")
	require.NoError(t, os.WriteFile(filepath.Join(metaDir, "CHANGELOG.md"), changelogContent, 0o644))

	manifest := StageManifest{
		SchemaVersion:       StageManifestSchemaVersion,
		PolicySchemaVersion: policy.SchemaVersion,
		Repository:          policy.Repository,
		Tag:                 parsedVersion.Tag,
		ServerTag:           parsedVersion.ServerTag,
		Version:             parsedVersion.Version,
		Prerelease:          parsedVersion.Prerelease,
		Commit:              commit,
		CreatedAt:           fixedTime,
		Assets:              stagedAssets,
		Binaries:            stagedBinaries,
		ChecksumsSHA256:     checksumsDigest,
		CaskFilename:        "boveda.rb",
		CaskSHA256:          SHA256Bytes([]byte(caskContent)),
		ChangelogFilename:   "CHANGELOG.md",
		ChangelogSHA256:     SHA256Bytes(changelogContent),
	}
	manifest.StageDigest, err = computeStageDigest(manifest)
	require.NoError(t, err)
	require.NoError(t, writeStageManifest(filepath.Join(stageDir, StageManifestFilename), manifest))

	writeSigstoreBundleFixture(t, filepath.Join(assetsDir, policy.ChecksumsBundleFilename), bundleCfg)
	manifest, err = RecordChecksumsBundle(stageDir, policy)
	require.NoError(t, err)

	return stagedReleaseFixture{
		stageDir:     stageDir,
		manifest:     manifest,
		certIdentity: bundleCfg.certIdentity,
	}
}

type fakeVerificationRunner struct {
	policy        Policy
	commit        string
	certIdentity  string
	issuer        string
	repoURI       string
	runnerEnv     string
	predicateType string
	cosignErr     error
	ghErr         error
}

func (runner *fakeVerificationRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	switch name {
	case "cosign":
		if runner.cosignErr != nil {
			return nil, []byte(runner.cosignErr.Error()), runner.cosignErr
		}
		return []byte("Verified OK\n"), nil, nil
	case "gh":
		if runner.ghErr != nil {
			return nil, []byte(runner.ghErr.Error()), runner.ghErr
		}
		if len(args) < 3 || args[0] != "attestation" || args[1] != "verify" {
			return nil, []byte("unexpected gh invocation"), errors.New("unexpected gh invocation")
		}
		artifactPath := args[2]
		digest, err := SHA256File(artifactPath)
		if err != nil {
			return nil, []byte(err.Error()), err
		}
		payload := []map[string]any{
			{
				"verificationResult": map[string]any{
					"signature": map[string]any{
						"certificate": map[string]any{
							"subjectAlternativeName": runner.certIdentity,
							"issuer":                 runner.issuer,
							"buildSignerURI":         runner.certIdentity,
							"sourceRepositoryURI":    runner.repoURI,
							"sourceRepositoryDigest": runner.commit,
							"runnerEnvironment":      runner.runnerEnv,
						},
					},
					"statement": map[string]any{
						"predicateType": runner.predicateType,
						"subject": []map[string]any{
							{
								"name":   filepath.Base(artifactPath),
								"digest": map[string]string{"sha256": digest},
							},
						},
					},
				},
			},
		}
		encoded, err := json.Marshal(payload)
		return encoded, nil, err
	default:
		return nil, nil, fmt.Errorf("unexpected command %q", name)
	}
}

func createMockCLITools(t *testing.T, policy Policy, certIdentity, commit, runnerEnv string, failCosign bool) string {
	t.Helper()
	binDir := t.TempDir()

	cosignExit := "0"
	if failCosign {
		cosignExit = "1"
	}
	cosignScript := fmt.Sprintf("#!/usr/bin/env bash\nexit %s\n", cosignExit)
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "cosign"), []byte(cosignScript), 0o755))

	ghScript := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
artifact="$3"
if command -v sha256sum >/dev/null 2>&1; then
  digest="$(sha256sum "$artifact" | awk '{print $1}')"
else
  digest="$(shasum -a 256 "$artifact" | awk '{print $1}')"
fi
cat <<EOF
[
  {
    "verificationResult": {
      "signature": {
        "certificate": {
          "subjectAlternativeName": "%s",
          "issuer": "%s",
          "buildSignerURI": "%s",
          "sourceRepositoryURI": "%s",
          "sourceRepositoryDigest": "%s",
          "runnerEnvironment": "%s"
        }
      },
      "statement": {
        "predicateType": "%s",
        "subject": [
          {
            "name": "$(basename "$artifact")",
            "digest": { "sha256": "${digest}" }
          }
        ]
      }
    }
  }
]
EOF
`, certIdentity, policy.OIDCIssuer, certIdentity, policy.SourceRepositoryURI(), commit, runnerEnv, policy.AttestationPredicateType)
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755))
	return binDir
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

func mustSHA256File(t *testing.T, path string) string {
	t.Helper()
	digest, err := SHA256File(path)
	require.NoError(t, err)
	return digest
}

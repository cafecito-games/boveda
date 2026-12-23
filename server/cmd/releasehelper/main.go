// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

// Command releasehelper stages GoReleaser server outputs once, generates SPDX
// 2.3 JSON SBOMs and canonical 18-entry checksums.txt manifests, verifies
// staged artifacts and attestations before publication, and reconciles GitHub
// Release and Homebrew tap promotion idempotently.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cafecito-games/boveda/server/internal/releaseverify"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "releasehelper: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: releasehelper <stage|record-bundle|verify-stage|verify-install|publish|publish-homebrew> [flags]")
	}
	subcommand := args[0]
	subArgs := args[1:]

	switch subcommand {
	case "stage":
		return runStage(subArgs, stdout)
	case "record-bundle":
		return runRecordBundle(subArgs, stdout)
	case "verify-stage":
		return runVerifyStage(ctx, subArgs, stdout)
	case "verify-install":
		return runVerifyInstall(ctx, subArgs, stdout)
	case "publish":
		return runPublish(ctx, subArgs, stdout)
	case "publish-homebrew":
		return runPublishHomebrew(ctx, subArgs, stdout)
	default:
		return fmt.Errorf("unknown subcommand %q", subcommand)
	}
}

func loadPolicyFlag(policyPath string) (releaseverify.Policy, error) {
	if strings.TrimSpace(policyPath) == "" {
		return releaseverify.DefaultPolicy(), nil
	}
	return releaseverify.LoadPolicy(policyPath)
}

func writeJSONOutput(stdout io.Writer, value any) error {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	_, err = stdout.Write(encoded)
	return err
}

func runStage(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("stage", flag.ContinueOnError)
	distDir := fs.String("dist-dir", "dist", "GoReleaser dist directory")
	stageDir := fs.String("stage-dir", "staged", "output staging directory")
	version := fs.String("version", "", "release version or tag (e.g. v0.5.0 or server/v0.5.0-rc.1)")
	commit := fs.String("commit", "", "exact 40-char git commit SHA")
	policyPath := fs.String("policy", "", "optional path to verifier policy JSON")
	createdAt := fs.String("created-at", "", "optional RFC3339 UTC timestamp for deterministic SBOM/stage metadata")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy, err := loadPolicyFlag(*policyPath)
	if err != nil {
		return err
	}
	var timestamp time.Time
	if strings.TrimSpace(*createdAt) != "" {
		timestamp, err = time.Parse(time.RFC3339, *createdAt)
		if err != nil {
			return fmt.Errorf("parse --created-at: %w", err)
		}
	}

	manifest, err := releaseverify.StageFromGoReleaser(releaseverify.StageOptions{
		Policy:    policy,
		DistDir:   *distDir,
		StageDir:  *stageDir,
		Version:   *version,
		Commit:    *commit,
		CreatedAt: timestamp,
	})
	if err != nil {
		return err
	}
	return writeJSONOutput(stdout, manifest)
}

func runRecordBundle(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("record-bundle", flag.ContinueOnError)
	stageDir := fs.String("stage-dir", "staged", "staging directory")
	policyPath := fs.String("policy", "", "optional path to verifier policy JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy, err := loadPolicyFlag(*policyPath)
	if err != nil {
		return err
	}
	manifest, err := releaseverify.RecordChecksumsBundle(*stageDir, policy)
	if err != nil {
		return err
	}
	return writeJSONOutput(stdout, manifest)
}

func runVerifyStage(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify-stage", flag.ContinueOnError)
	stageDir := fs.String("stage-dir", "staged", "staging directory")
	expectedStageDigest := fs.String("expected-stage-digest", "", "expected immutable stage digest")
	archiveBundle := fs.String("archive-bundle", "", "optional offline archive attestation bundle path")
	binaryBundle := fs.String("binary-bundle", "", "optional offline binary attestation bundle path")
	policyPath := fs.String("policy", "", "optional path to verifier policy JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy, err := loadPolicyFlag(*policyPath)
	if err != nil {
		return err
	}
	receipts, err := releaseverify.VerifyAllStagedPlatforms(ctx, releaseverify.VerifyStageOptions{
		Policy:                   policy,
		StageDir:                 *stageDir,
		ExpectedStageDigest:      *expectedStageDigest,
		ArchiveAttestationBundle: *archiveBundle,
		BinaryAttestationBundle:  *binaryBundle,
	})
	if err != nil {
		return err
	}
	return writeJSONOutput(stdout, receipts)
}

func runVerifyInstall(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify-install", flag.ContinueOnError)
	assetDir := fs.String("asset-dir", "", "directory containing downloaded/staged release assets")
	version := fs.String("version", "", "expected release version or tag")
	commit := fs.String("commit", "", "expected 40-char git commit SHA")
	goos := fs.String("os", "", "target operating system (darwin, linux, windows)")
	goarch := fs.String("arch", "", "target architecture (amd64, arm64)")
	installPath := fs.String("install-path", "", "optional destination path for atomic binary installation")
	receiptPath := fs.String("receipt-path", "", "optional path to write versioned verification receipt")
	archiveBundle := fs.String("archive-bundle", "", "optional offline archive attestation bundle path")
	binaryBundle := fs.String("binary-bundle", "", "optional offline binary attestation bundle path")
	policyPath := fs.String("policy", "", "optional path to verifier policy JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy, err := loadPolicyFlag(*policyPath)
	if err != nil {
		return err
	}
	receipt, err := releaseverify.VerifyPlatform(ctx, releaseverify.VerifyPlatformOptions{
		Policy:                   policy,
		AssetDir:                 *assetDir,
		Version:                  *version,
		Commit:                   *commit,
		GOOS:                     *goos,
		GOARCH:                   *goarch,
		InstallPath:              *installPath,
		ReceiptPath:              *receiptPath,
		ToolName:                 "boveda-releasehelper-verify-install",
		ArchiveAttestationBundle: *archiveBundle,
		BinaryAttestationBundle:  *binaryBundle,
	})
	if err != nil {
		return err
	}
	return writeJSONOutput(stdout, receipt)
}

func runPublish(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	stageDir := fs.String("stage-dir", "staged", "staging directory")
	expectedStageDigest := fs.String("expected-stage-digest", "", "expected immutable stage digest")
	repository := fs.String("repo", "", "GitHub repository owner/name (defaults to policy repository)")
	apiURL := fs.String("api-url", "https://api.github.com", "GitHub REST API base URL")
	cleanOnFailure := fs.Bool("clean-on-failure", true, "remove staging directory if publication fails")
	policyPath := fs.String("policy", "", "optional path to verifier policy JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy, err := loadPolicyFlag(*policyPath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*expectedStageDigest) == "" {
		return errors.New("--expected-stage-digest is required")
	}
	token := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	if token == "" {
		return errors.New("GITHUB_TOKEN environment variable is required")
	}
	repo := strings.TrimSpace(*repository)
	if repo == "" {
		repo = policy.Repository
	}

	releaseClient := releaseverify.NewGitHubReleaseClient(repo, token)
	releaseClient.BaseAPIURL = *apiURL

	result, err := releaseverify.PublishStagedRelease(ctx, releaseverify.PublishOptions{
		Policy:                policy,
		StageDir:              *stageDir,
		ExpectedStageDigest:   *expectedStageDigest,
		ReleaseClient:         releaseClient,
		CleanStagingOnFailure: *cleanOnFailure,
	})
	if err != nil {
		return err
	}
	return writeJSONOutput(stdout, result)
}

func runPublishHomebrew(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("publish-homebrew", flag.ContinueOnError)
	stageDir := fs.String("stage-dir", "staged", "staging directory")
	expectedStageDigest := fs.String("expected-stage-digest", "", "expected immutable stage digest")
	tapRepo := fs.String("tap-repo", "cafecito-games/homebrew-tap", "Homebrew tap repository owner/name")
	caskPath := fs.String("cask-path", "Casks/boveda.rb", "path to cask file in tap repository")
	policyPath := fs.String("policy", "", "optional path to verifier policy JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	policy, err := loadPolicyFlag(*policyPath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*expectedStageDigest) == "" {
		return errors.New("--expected-stage-digest is required")
	}
	token := strings.TrimSpace(os.Getenv("HOMEBREW_TAP_TOKEN"))
	if token == "" {
		return errors.New("HOMEBREW_TAP_TOKEN environment variable is required")
	}

	tapClient := releaseverify.NewGitHubHomebrewTapClient(*tapRepo, token)
	updated, err := releaseverify.PublishStagedHomebrewCask(ctx, releaseverify.PublishHomebrewOptions{
		Policy:              policy,
		StageDir:            *stageDir,
		ExpectedStageDigest: *expectedStageDigest,
		HomebrewTapClient:   tapClient,
		CaskRepoPath:        *caskPath,
	})
	if err != nil {
		return err
	}
	return writeJSONOutput(stdout, map[string]any{
		"tap_repo":         *tapRepo,
		"cask_path":        *caskPath,
		"homebrew_updated": updated,
	})
}

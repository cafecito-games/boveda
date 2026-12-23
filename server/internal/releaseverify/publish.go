// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ErrNotFound signals a missing remote release, tag, or tap file.
var ErrNotFound = errors.New("not found")

// RemoteRelease represents a GitHub Release record for idempotent reconciliation.
type RemoteRelease struct {
	ID              int64
	TagName         string
	Name            string
	TargetCommitish string
	Draft           bool
	Prerelease      bool
	UploadURL       string
	HTMLURL         string
}

// RemoteAsset represents an uploaded GitHub Release asset.
type RemoteAsset struct {
	ID     int64
	Name   string
	SHA256 string
	Size   int64
}

// ReleaseClient abstracts GitHub Release publication operations for testability.
type ReleaseClient interface {
	GetTagCommit(ctx context.Context, tag string) (string, error)
	GetReleaseByTag(ctx context.Context, tag string) (RemoteRelease, error)
	CreateDraftRelease(ctx context.Context, tag, commit, body string, prerelease bool) (RemoteRelease, error)
	ListReleaseAssets(ctx context.Context, releaseID int64) ([]RemoteAsset, error)
	UploadReleaseAsset(ctx context.Context, release RemoteRelease, name string, content []byte) (RemoteAsset, error)
	PublishRelease(ctx context.Context, releaseID int64, prerelease bool) (RemoteRelease, error)
}

// RemoteCaskFile represents an existing Homebrew cask file in the tap repository.
type RemoteCaskFile struct {
	Content []byte
	BlobSHA string
}

// HomebrewTapClient abstracts Homebrew tap updates so cask publication is gated
// strictly behind verified release promotion.
type HomebrewTapClient interface {
	GetCask(ctx context.Context, path string) (RemoteCaskFile, error)
	UpdateCask(ctx context.Context, path string, content []byte, previousBlobSHA string, commitMessage string) error
}

// PublishOptions configures verify-before-promote release publication.
type PublishOptions struct {
	Policy                Policy
	StageDir              string
	ExpectedStageDigest   string
	ReleaseClient         ReleaseClient
	HomebrewTapClient     HomebrewTapClient
	CaskRepoPath          string
	CleanStagingOnFailure bool
}

// PublishResult summarizes the reconciled publication outcome.
type PublishResult struct {
	ReleaseID       int64    `json:"release_id"`
	Tag             string   `json:"tag"`
	Commit          string   `json:"commit"`
	Prerelease      bool     `json:"prerelease"`
	UploadedAssets  []string `json:"uploaded_assets"`
	ReusedAssets    []string `json:"reused_assets"`
	Promoted        bool     `json:"promoted"`
	HomebrewUpdated bool     `json:"homebrew_updated"`
}

// PublishStagedRelease verifies staged bytes against stage-manifest.json,
// idempotently reconciles and uploads assets into a draft GitHub Release,
// refuses conflicting or unexpected assets, promotes the release only after all
// 14 expected assets match exact staged digests, and only then updates the
// Homebrew cask for non-prerelease tags.
func PublishStagedRelease(ctx context.Context, opts PublishOptions) (result PublishResult, retErr error) {
	defer func() {
		if retErr != nil && opts.CleanStagingOnFailure && strings.TrimSpace(opts.StageDir) != "" {
			_ = os.RemoveAll(opts.StageDir)
		}
	}()

	if opts.ReleaseClient == nil {
		return PublishResult{}, errors.New("release client is required")
	}

	// Re-verify all staged files and stage_digest before touching any remote state.
	manifest, err := VerifyStageIntegrity(opts.StageDir, opts.ExpectedStageDigest, opts.Policy)
	if err != nil {
		return PublishResult{}, fmt.Errorf("pre-publish stage verification failed: %w", err)
	}

	result.Tag = manifest.Tag
	result.Commit = manifest.Commit
	result.Prerelease = manifest.Prerelease

	// If the release tag already exists remotely, confirm it points to the exact staged commit.
	existingTagCommit, err := opts.ReleaseClient.GetTagCommit(ctx, manifest.Tag)
	tagExists := err == nil
	if err != nil && !errors.Is(err, ErrNotFound) {
		return PublishResult{}, fmt.Errorf("check existing tag %q: %w", manifest.Tag, err)
	}
	if tagExists && existingTagCommit != manifest.Commit {
		return PublishResult{}, fmt.Errorf("existing tag %q points to commit %s, refusing to publish staged commit %s", manifest.Tag, existingTagCommit, manifest.Commit)
	}

	var changelogBody string
	if manifest.ChangelogFilename != "" {
		changelogBytes, readErr := os.ReadFile(filepath.Join(opts.StageDir, "meta", manifest.ChangelogFilename))
		if readErr != nil {
			return PublishResult{}, fmt.Errorf("read staged changelog: %w", readErr)
		}
		changelogBody = string(changelogBytes)
	}

	release, err := opts.ReleaseClient.GetReleaseByTag(ctx, manifest.Tag)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			return PublishResult{}, fmt.Errorf("look up release %q: %w", manifest.Tag, err)
		}
		release, err = opts.ReleaseClient.CreateDraftRelease(ctx, manifest.Tag, manifest.Commit, changelogBody, manifest.Prerelease)
		if err != nil {
			return PublishResult{}, fmt.Errorf("create draft release %q: %w", manifest.Tag, err)
		}
	} else {
		if release.TagName != manifest.Tag {
			return PublishResult{}, fmt.Errorf("remote release tag %q does not match staged tag %q", release.TagName, manifest.Tag)
		}
		if !tagExists {
			// When no git tag exists yet, GitHub creates it from target_commitish upon
			// promotion; require target_commitish to be pinned to the exact staged commit.
			if release.TargetCommitish != manifest.Commit {
				return PublishResult{}, fmt.Errorf("remote release %q target_commitish %q must equal staged commit %s when git tag does not yet exist", manifest.Tag, release.TargetCommitish, manifest.Commit)
			}
		} else if release.TargetCommitish != "" && commitSHARegexp.MatchString(release.TargetCommitish) && release.TargetCommitish != manifest.Commit {
			return PublishResult{}, fmt.Errorf("remote release %q target_commitish %s does not match staged commit %s", manifest.Tag, release.TargetCommitish, manifest.Commit)
		}
		if release.Prerelease != manifest.Prerelease {
			return PublishResult{}, fmt.Errorf("remote release %q prerelease=%t conflicts with staged prerelease=%t", manifest.Tag, release.Prerelease, manifest.Prerelease)
		}
	}
	result.ReleaseID = release.ID

	existingAssets, err := opts.ReleaseClient.ListReleaseAssets(ctx, release.ID)
	if err != nil {
		return PublishResult{}, fmt.Errorf("list assets for release %q: %w", manifest.Tag, err)
	}

	existingByName := make(map[string]RemoteAsset, len(existingAssets))
	for _, asset := range existingAssets {
		if _, duplicate := existingByName[asset.Name]; duplicate {
			return PublishResult{}, fmt.Errorf("remote release %q contains duplicate asset %q", manifest.Tag, asset.Name)
		}
		expectedDigest, expected := manifest.Assets[asset.Name]
		if !expected {
			return PublishResult{}, fmt.Errorf("remote release %q contains unexpected asset %q", manifest.Tag, asset.Name)
		}
		if asset.SHA256 == "" {
			return PublishResult{}, fmt.Errorf("remote asset %q is missing digest for reconciliation", asset.Name)
		}
		if asset.SHA256 != expectedDigest {
			return PublishResult{}, fmt.Errorf("remote asset %q digest %s conflicts with staged digest %s", asset.Name, asset.SHA256, expectedDigest)
		}
		existingByName[asset.Name] = asset
	}

	expectedNames := opts.Policy.ExpectedReleaseAssetNames(manifest.Version)
	sort.Strings(expectedNames)

	if !release.Draft {
		// An already-published release must already contain every exact staged asset.
		for _, name := range expectedNames {
			if _, ok := existingByName[name]; !ok {
				return PublishResult{}, fmt.Errorf("already-published release %q is missing staged asset %q", manifest.Tag, name)
			}
			result.ReusedAssets = append(result.ReusedAssets, name)
		}
	} else {
		for _, name := range expectedNames {
			if _, ok := existingByName[name]; ok {
				result.ReusedAssets = append(result.ReusedAssets, name)
				continue
			}
			expectedDigest := manifest.Assets[name]
			assetPath := filepath.Join(opts.StageDir, "assets", name)
			content, readErr := os.ReadFile(assetPath)
			if readErr != nil {
				return PublishResult{}, fmt.Errorf("read staged asset %q: %w", name, readErr)
			}
			if SHA256Bytes(content) != expectedDigest {
				return PublishResult{}, fmt.Errorf("staged asset %q changed on disk before upload", name)
			}
			uploaded, uploadErr := opts.ReleaseClient.UploadReleaseAsset(ctx, release, name, content)
			if uploadErr != nil {
				return PublishResult{}, fmt.Errorf("upload release asset %q: %w", name, uploadErr)
			}
			if uploaded.SHA256 != "" && uploaded.SHA256 != expectedDigest {
				return PublishResult{}, fmt.Errorf("uploaded asset %q digest %s does not match staged digest %s", name, uploaded.SHA256, expectedDigest)
			}
			result.UploadedAssets = append(result.UploadedAssets, name)
		}

		// Re-list and reconcile every asset before promoting draft -> published.
		verifiedAssets, listErr := opts.ReleaseClient.ListReleaseAssets(ctx, release.ID)
		if listErr != nil {
			return PublishResult{}, fmt.Errorf("re-list assets before promoting %q: %w", manifest.Tag, listErr)
		}
		if err := reconcileAssetList(verifiedAssets, manifest.Assets); err != nil {
			return PublishResult{}, fmt.Errorf("pre-promotion asset reconciliation failed for %q: %w", manifest.Tag, err)
		}

		if _, err := opts.ReleaseClient.PublishRelease(ctx, release.ID, manifest.Prerelease); err != nil {
			return PublishResult{}, fmt.Errorf("promote release %q: %w", manifest.Tag, err)
		}
		result.Promoted = true
	}

	// Only update Homebrew cask AFTER release promotion succeeds and only for stable releases.
	if opts.HomebrewTapClient != nil && !manifest.Prerelease {
		updated, err := PublishStagedHomebrewCask(ctx, PublishHomebrewOptions{
			Policy:              opts.Policy,
			StageDir:            opts.StageDir,
			ExpectedStageDigest: manifest.StageDigest,
			HomebrewTapClient:   opts.HomebrewTapClient,
			CaskRepoPath:        opts.CaskRepoPath,
		})
		if err != nil {
			return result, err
		}
		result.HomebrewUpdated = updated
	}

	return result, nil
}

// PublishHomebrewOptions configures gated Homebrew cask publication from an
// already-verified staged release.
type PublishHomebrewOptions struct {
	Policy              Policy
	StageDir            string
	ExpectedStageDigest string
	HomebrewTapClient   HomebrewTapClient
	CaskRepoPath        string
}

// PublishStagedHomebrewCask publishes the staged, digest-verified Homebrew cask
// to the tap repository for stable releases only.
func PublishStagedHomebrewCask(ctx context.Context, opts PublishHomebrewOptions) (bool, error) {
	if opts.HomebrewTapClient == nil {
		return false, errors.New("homebrew tap client is required")
	}
	manifest, err := VerifyStageIntegrity(opts.StageDir, opts.ExpectedStageDigest, opts.Policy)
	if err != nil {
		return false, fmt.Errorf("pre-homebrew stage verification failed: %w", err)
	}
	if manifest.Prerelease {
		return false, nil
	}

	caskRepoPath := strings.TrimSpace(opts.CaskRepoPath)
	if caskRepoPath == "" {
		caskRepoPath = "Casks/boveda.rb"
	}

	stagedCaskPath := filepath.Join(opts.StageDir, "meta", manifest.CaskFilename)
	stagedCaskContent, err := os.ReadFile(stagedCaskPath)
	if err != nil {
		return false, fmt.Errorf("read staged cask: %w", err)
	}
	if SHA256Bytes(stagedCaskContent) != manifest.CaskSHA256 {
		return false, errors.New("staged cask changed on disk before Homebrew publication")
	}

	existing, err := opts.HomebrewTapClient.GetCask(ctx, caskRepoPath)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return false, fmt.Errorf("read existing tap cask %q: %w", caskRepoPath, err)
	}
	if err == nil {
		if bytes.Equal(existing.Content, stagedCaskContent) {
			return false, nil
		}
		if existingVersion, ok := ParseHomebrewCaskVersion(existing.Content); ok && existingVersion == manifest.Version {
			return false, fmt.Errorf("tap cask %q already declares version %q with conflicting bytes", caskRepoPath, manifest.Version)
		}
	}

	commitMessage := fmt.Sprintf("Brew cask update for %s version %s", opts.Policy.ProjectName, manifest.Tag)
	if err := opts.HomebrewTapClient.UpdateCask(ctx, caskRepoPath, stagedCaskContent, existing.BlobSHA, commitMessage); err != nil {
		return false, fmt.Errorf("update tap cask %q: %w", caskRepoPath, err)
	}
	return true, nil
}

func reconcileAssetList(assets []RemoteAsset, expected map[string]string) error {
	if len(assets) != len(expected) {
		return fmt.Errorf("remote asset count %d does not match expected %d", len(assets), len(expected))
	}
	seen := make(map[string]struct{}, len(assets))
	for _, asset := range assets {
		if _, duplicate := seen[asset.Name]; duplicate {
			return fmt.Errorf("duplicate remote asset %q", asset.Name)
		}
		seen[asset.Name] = struct{}{}
		expectedDigest, ok := expected[asset.Name]
		if !ok {
			return fmt.Errorf("unexpected remote asset %q", asset.Name)
		}
		if asset.SHA256 != expectedDigest {
			return fmt.Errorf("remote asset %q digest %s does not match expected %s", asset.Name, asset.SHA256, expectedDigest)
		}
	}
	return nil
}

// GitHubReleaseClient implements ReleaseClient against the GitHub REST API.
type GitHubReleaseClient struct {
	BaseAPIURL string
	Repository string
	Token      string
	HTTPClient *http.Client
}

// NewGitHubReleaseClient constructs a GitHub REST API client for owner/repo.
func NewGitHubReleaseClient(repository, token string) *GitHubReleaseClient {
	return &GitHubReleaseClient{
		BaseAPIURL: "https://api.github.com",
		Repository: repository,
		Token:      token,
		HTTPClient: &http.Client{},
	}
}

func (client *GitHubReleaseClient) httpClient() *http.Client {
	if client.HTTPClient != nil {
		return client.HTTPClient
	}
	return http.DefaultClient
}

func (client *GitHubReleaseClient) baseURL() string {
	return strings.TrimRight(client.BaseAPIURL, "/")
}

func (client *GitHubReleaseClient) doJSON(ctx context.Context, method, requestURL string, body any, target any) (int, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, requestURL, reader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if client.Token != "" {
		req.Header.Set("Authorization", "Bearer "+client.Token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := client.httpClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("github API %s %s returned %d: %s", method, requestURL, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if target != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, target); err != nil {
			return resp.StatusCode, fmt.Errorf("decode github API response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// GetTagCommit resolves a git tag ref to its peeled commit SHA via the GitHub Git Data API.
func (client *GitHubReleaseClient) GetTagCommit(ctx context.Context, tag string) (string, error) {
	refURL := fmt.Sprintf("%s/repos/%s/git/ref/tags/%s", client.baseURL(), client.Repository, url.PathEscape(tag))
	var refResp struct {
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	if _, err := client.doJSON(ctx, http.MethodGet, refURL, nil, &refResp); err != nil {
		return "", err
	}
	if refResp.Object.Type == "commit" {
		return refResp.Object.SHA, nil
	}
	if refResp.Object.Type == "tag" {
		tagURL := fmt.Sprintf("%s/repos/%s/git/tags/%s", client.baseURL(), client.Repository, refResp.Object.SHA)
		var tagResp struct {
			Object struct {
				SHA string `json:"sha"`
			} `json:"object"`
		}
		if _, err := client.doJSON(ctx, http.MethodGet, tagURL, nil, &tagResp); err != nil {
			return "", err
		}
		return tagResp.Object.SHA, nil
	}
	return "", fmt.Errorf("unexpected git ref object type %q for tag %q", refResp.Object.Type, tag)
}

type githubReleasePayload struct {
	ID              int64  `json:"id"`
	TagName         string `json:"tag_name"`
	Name            string `json:"name"`
	TargetCommitish string `json:"target_commitish"`
	Draft           bool   `json:"draft"`
	Prerelease      bool   `json:"prerelease"`
	UploadURL       string `json:"upload_url"`
	HTMLURL         string `json:"html_url"`
}

func (payload githubReleasePayload) toRemote() RemoteRelease {
	return RemoteRelease(payload)
}

// GetReleaseByTag looks up a published or draft release matching tag.
func (client *GitHubReleaseClient) GetReleaseByTag(ctx context.Context, tag string) (RemoteRelease, error) {
	// Published releases are indexed by tag endpoint; draft releases only appear in list releases.
	byTagURL := fmt.Sprintf("%s/repos/%s/releases/tags/%s", client.baseURL(), client.Repository, url.PathEscape(tag))
	var single githubReleasePayload
	if _, err := client.doJSON(ctx, http.MethodGet, byTagURL, nil, &single); err == nil {
		return single.toRemote(), nil
	} else if !errors.Is(err, ErrNotFound) {
		return RemoteRelease{}, err
	}

	listURL := fmt.Sprintf("%s/repos/%s/releases?per_page=100", client.baseURL(), client.Repository)
	var releases []githubReleasePayload
	if _, err := client.doJSON(ctx, http.MethodGet, listURL, nil, &releases); err != nil {
		return RemoteRelease{}, err
	}
	for _, release := range releases {
		if release.TagName == tag {
			return release.toRemote(), nil
		}
	}
	return RemoteRelease{}, ErrNotFound
}

// CreateDraftRelease creates an unpublished draft GitHub Release.
func (client *GitHubReleaseClient) CreateDraftRelease(ctx context.Context, tag, commit, body string, prerelease bool) (RemoteRelease, error) {
	createURL := fmt.Sprintf("%s/repos/%s/releases", client.baseURL(), client.Repository)
	reqBody := map[string]any{
		"tag_name":         tag,
		"target_commitish": commit,
		"name":             tag,
		"body":             body,
		"draft":            true,
		"prerelease":       prerelease,
	}
	var created githubReleasePayload
	if _, err := client.doJSON(ctx, http.MethodPost, createURL, reqBody, &created); err != nil {
		return RemoteRelease{}, err
	}
	return created.toRemote(), nil
}

type githubAssetPayload struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

func (payload githubAssetPayload) toRemote() RemoteAsset {
	return RemoteAsset{
		ID:     payload.ID,
		Name:   payload.Name,
		SHA256: strings.TrimPrefix(payload.Digest, "sha256:"),
		Size:   payload.Size,
	}
}

// ListReleaseAssets lists all assets attached to a GitHub Release.
func (client *GitHubReleaseClient) ListReleaseAssets(ctx context.Context, releaseID int64) ([]RemoteAsset, error) {
	assetsURL := fmt.Sprintf("%s/repos/%s/releases/%d/assets?per_page=100", client.baseURL(), client.Repository, releaseID)
	var assets []githubAssetPayload
	if _, err := client.doJSON(ctx, http.MethodGet, assetsURL, nil, &assets); err != nil {
		return nil, err
	}
	out := make([]RemoteAsset, 0, len(assets))
	for _, asset := range assets {
		out = append(out, asset.toRemote())
	}
	return out, nil
}

// UploadReleaseAsset uploads one release asset byte payload to GitHub's upload endpoint.
func (client *GitHubReleaseClient) UploadReleaseAsset(ctx context.Context, release RemoteRelease, name string, content []byte) (RemoteAsset, error) {
	baseUpload := release.UploadURL
	if idx := strings.Index(baseUpload, "{"); idx >= 0 {
		baseUpload = baseUpload[:idx]
	}
	uploadURL := baseUpload + "?name=" + url.QueryEscape(name)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(content))
	if err != nil {
		return RemoteAsset{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/octet-stream")
	if client.Token != "" {
		req.Header.Set("Authorization", "Bearer "+client.Token)
	}

	resp, err := client.httpClient().Do(req)
	if err != nil {
		return RemoteAsset{}, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return RemoteAsset{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return RemoteAsset{}, fmt.Errorf("upload asset %q returned %d: %s", name, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	var uploaded githubAssetPayload
	if err := json.Unmarshal(respBytes, &uploaded); err != nil {
		return RemoteAsset{}, fmt.Errorf("decode upload asset response: %w", err)
	}
	return uploaded.toRemote(), nil
}

// PublishRelease promotes a draft GitHub Release to published.
func (client *GitHubReleaseClient) PublishRelease(ctx context.Context, releaseID int64, prerelease bool) (RemoteRelease, error) {
	patchURL := fmt.Sprintf("%s/repos/%s/releases/%d", client.baseURL(), client.Repository, releaseID)
	reqBody := map[string]any{
		"draft":      false,
		"prerelease": prerelease,
	}
	var updated githubReleasePayload
	if _, err := client.doJSON(ctx, http.MethodPatch, patchURL, reqBody, &updated); err != nil {
		return RemoteRelease{}, err
	}
	return updated.toRemote(), nil
}

// GitHubHomebrewTapClient updates a cask file in a Homebrew tap repository via
// the GitHub Contents API.
type GitHubHomebrewTapClient struct {
	client *GitHubReleaseClient
}

// NewGitHubHomebrewTapClient constructs a Contents API client for a Homebrew tap repo.
func NewGitHubHomebrewTapClient(tapRepository, token string) *GitHubHomebrewTapClient {
	return &GitHubHomebrewTapClient{
		client: NewGitHubReleaseClient(tapRepository, token),
	}
}

// GetCask reads an existing cask file and its blob SHA from the tap repository.
func (tap *GitHubHomebrewTapClient) GetCask(ctx context.Context, path string) (RemoteCaskFile, error) {
	contentsURL := fmt.Sprintf("%s/repos/%s/contents/%s", tap.client.baseURL(), tap.client.Repository, path)
	var resp struct {
		SHA      string `json:"sha"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if _, err := tap.client.doJSON(ctx, http.MethodGet, contentsURL, nil, &resp); err != nil {
		return RemoteCaskFile{}, err
	}
	cleaned := strings.ReplaceAll(resp.Content, "\n", "")
	decoded, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return RemoteCaskFile{}, fmt.Errorf("decode tap cask content: %w", err)
	}
	return RemoteCaskFile{
		Content: decoded,
		BlobSHA: resp.SHA,
	}, nil
}

// UpdateCask creates or updates the cask file in the tap repository.
func (tap *GitHubHomebrewTapClient) UpdateCask(ctx context.Context, path string, content []byte, previousBlobSHA, commitMessage string) error {
	contentsURL := fmt.Sprintf("%s/repos/%s/contents/%s", tap.client.baseURL(), tap.client.Repository, path)
	body := map[string]any{
		"message": commitMessage,
		"content": base64.StdEncoding.EncodeToString(content),
	}
	if previousBlobSHA != "" {
		body["sha"] = previousBlobSHA
	}
	_, err := tap.client.doJSON(ctx, http.MethodPut, contentsURL, body, nil)
	return err
}

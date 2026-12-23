// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockReleaseAPI struct {
	events            []string
	tagCommits        map[string]string
	releasesByTag     map[string]*RemoteRelease
	assetsByReleaseID map[int64][]RemoteAsset
	failOnUploadCount int
	uploadAttempts    int
	nextReleaseID     int64
	nextAssetID       int64
}

func newMockReleaseAPI() *mockReleaseAPI {
	return &mockReleaseAPI{
		tagCommits:        make(map[string]string),
		releasesByTag:     make(map[string]*RemoteRelease),
		assetsByReleaseID: make(map[int64][]RemoteAsset),
		nextReleaseID:     100,
		nextAssetID:       1000,
	}
}

func (api *mockReleaseAPI) GetTagCommit(_ context.Context, tag string) (string, error) {
	api.events = append(api.events, "GetTagCommit:"+tag)
	commit, ok := api.tagCommits[tag]
	if !ok {
		return "", ErrNotFound
	}
	return commit, nil
}

func (api *mockReleaseAPI) GetReleaseByTag(_ context.Context, tag string) (RemoteRelease, error) {
	api.events = append(api.events, "GetReleaseByTag:"+tag)
	release, ok := api.releasesByTag[tag]
	if !ok {
		return RemoteRelease{}, ErrNotFound
	}
	return *release, nil
}

func (api *mockReleaseAPI) CreateDraftRelease(_ context.Context, tag, commit, _ string, prerelease bool) (RemoteRelease, error) {
	api.events = append(api.events, "CreateDraftRelease:"+tag)
	api.nextReleaseID++
	release := RemoteRelease{
		ID:              api.nextReleaseID,
		TagName:         tag,
		Name:            tag,
		TargetCommitish: commit,
		Draft:           true,
		Prerelease:      prerelease,
		UploadURL:       "https://uploads.example/assets{?name}",
	}
	api.releasesByTag[tag] = &release
	return release, nil
}

func (api *mockReleaseAPI) ListReleaseAssets(_ context.Context, releaseID int64) ([]RemoteAsset, error) {
	api.events = append(api.events, fmt.Sprintf("ListReleaseAssets:%d", releaseID))
	assets := api.assetsByReleaseID[releaseID]
	copied := make([]RemoteAsset, len(assets))
	copy(copied, assets)
	return copied, nil
}

func (api *mockReleaseAPI) UploadReleaseAsset(_ context.Context, release RemoteRelease, name string, content []byte) (RemoteAsset, error) {
	api.uploadAttempts++
	api.events = append(api.events, "UploadReleaseAsset:"+name)
	if api.failOnUploadCount > 0 && api.uploadAttempts == api.failOnUploadCount {
		return RemoteAsset{}, errors.New("simulated transient upload failure")
	}
	api.nextAssetID++
	asset := RemoteAsset{
		ID:     api.nextAssetID,
		Name:   name,
		SHA256: SHA256Bytes(content),
		Size:   int64(len(content)),
	}
	api.assetsByReleaseID[release.ID] = append(api.assetsByReleaseID[release.ID], asset)
	return asset, nil
}

func (api *mockReleaseAPI) PublishRelease(_ context.Context, releaseID int64, prerelease bool) (RemoteRelease, error) {
	api.events = append(api.events, fmt.Sprintf("PublishRelease:%d", releaseID))
	for _, release := range api.releasesByTag {
		if release.ID == releaseID {
			release.Draft = false
			release.Prerelease = prerelease
			return *release, nil
		}
	}
	return RemoteRelease{}, ErrNotFound
}

type mockHomebrewTapAPI struct {
	events       *[]string
	existing     *RemoteCaskFile
	updatedBytes []byte
	commitMsg    string
	updateCalls  int
}

func (tap *mockHomebrewTapAPI) GetCask(_ context.Context, path string) (RemoteCaskFile, error) {
	*tap.events = append(*tap.events, "GetCask:"+path)
	if tap.existing == nil {
		return RemoteCaskFile{}, ErrNotFound
	}
	return *tap.existing, nil
}

func (tap *mockHomebrewTapAPI) UpdateCask(_ context.Context, path string, content []byte, _ string, commitMessage string) error {
	*tap.events = append(*tap.events, "UpdateCask:"+path)
	tap.updateCalls++
	tap.updatedBytes = append([]byte(nil), content...)
	tap.commitMsg = commitMessage
	tap.existing = &RemoteCaskFile{Content: tap.updatedBytes, BlobSHA: "new-blob-sha"}
	return nil
}

func TestPublishOrderingDraftUploadVerifyPromoteThenHomebrew(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
		certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
		issuer:       policy.OIDCIssuer,
		repoURI:      policy.SourceRepositoryURI(),
		commit:       testCommitA,
		runnerEnv:    "github-hosted",
	})

	releaseAPI := newMockReleaseAPI()
	tapAPI := &mockHomebrewTapAPI{events: &releaseAPI.events}

	result, err := PublishStagedRelease(context.Background(), PublishOptions{
		Policy:              policy,
		StageDir:            fixture.stageDir,
		ExpectedStageDigest: fixture.manifest.StageDigest,
		ReleaseClient:       releaseAPI,
		HomebrewTapClient:   tapAPI,
	})
	require.NoError(t, err)
	assert.True(t, result.Promoted)
	assert.True(t, result.HomebrewUpdated)
	assert.Len(t, result.UploadedAssets, 14)
	assert.Empty(t, result.ReusedAssets)

	// Verify strict ordering: CreateDraftRelease -> 14 uploads -> ListReleaseAssets -> PublishRelease -> GetCask -> UpdateCask.
	createIdx := slices.Index(releaseAPI.events, "CreateDraftRelease:v0.5.0")
	publishIdx := slices.Index(releaseAPI.events, fmt.Sprintf("PublishRelease:%d", result.ReleaseID))
	updateCaskIdx := slices.Index(releaseAPI.events, "UpdateCask:Casks/boveda.rb")
	require.NotEqual(t, -1, createIdx)
	require.NotEqual(t, -1, publishIdx)
	require.NotEqual(t, -1, updateCaskIdx)
	assert.Less(t, createIdx, publishIdx)
	assert.Less(t, publishIdx, updateCaskIdx)

	for idx, event := range releaseAPI.events {
		if strings.HasPrefix(event, "UploadReleaseAsset:") {
			assert.Greater(t, idx, createIdx)
			assert.Less(t, idx, publishIdx)
		}
	}
	assert.Equal(t, "Brew cask update for boveda version v0.5.0", tapAPI.commitMsg)
}

func TestPublishPartialUploadRetryReconcilesIdenticalAssets(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
		certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
		issuer:       policy.OIDCIssuer,
		repoURI:      policy.SourceRepositoryURI(),
		commit:       testCommitA,
		runnerEnv:    "github-hosted",
	})

	releaseAPI := newMockReleaseAPI()
	releaseAPI.failOnUploadCount = 6 // 5 assets uploaded, 6th fails.
	tapAPI := &mockHomebrewTapAPI{events: &releaseAPI.events}

	// First attempt fails mid-upload: draft MUST remain unpublished and Homebrew MUST NOT be updated.
	_, err := PublishStagedRelease(context.Background(), PublishOptions{
		Policy:              policy,
		StageDir:            fixture.stageDir,
		ExpectedStageDigest: fixture.manifest.StageDigest,
		ReleaseClient:       releaseAPI,
		HomebrewTapClient:   tapAPI,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "simulated transient upload failure")
	assert.True(t, releaseAPI.releasesByTag["v0.5.0"].Draft)
	assert.Equal(t, 0, tapAPI.updateCalls)

	// Retry with identical staged artifacts reuses the 5 existing assets and uploads only the remaining 9.
	releaseAPI.failOnUploadCount = 0
	retryResult, err := PublishStagedRelease(context.Background(), PublishOptions{
		Policy:              policy,
		StageDir:            fixture.stageDir,
		ExpectedStageDigest: fixture.manifest.StageDigest,
		ReleaseClient:       releaseAPI,
		HomebrewTapClient:   tapAPI,
	})
	require.NoError(t, err)
	assert.Len(t, retryResult.ReusedAssets, 5)
	assert.Len(t, retryResult.UploadedAssets, 9)
	assert.True(t, retryResult.Promoted)
	assert.True(t, retryResult.HomebrewUpdated)
	assert.False(t, releaseAPI.releasesByTag["v0.5.0"].Draft)
	assert.Equal(t, 1, tapAPI.updateCalls)
}

func TestPublishRefusesConflictingRemoteAssetAndCleansStaging(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
		certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
		issuer:       policy.OIDCIssuer,
		repoURI:      policy.SourceRepositoryURI(),
		commit:       testCommitA,
		runnerEnv:    "github-hosted",
	})

	releaseAPI := newMockReleaseAPI()
	releaseAPI.releasesByTag["v0.5.0"] = &RemoteRelease{
		ID:              200,
		TagName:         "v0.5.0",
		TargetCommitish: testCommitA,
		Draft:           true,
	}
	releaseAPI.assetsByReleaseID[200] = []RemoteAsset{
		{
			ID:     1,
			Name:   "checksums.txt",
			SHA256: SHA256Bytes([]byte("conflicting-remote-bytes")),
		},
	}
	tapAPI := &mockHomebrewTapAPI{events: &releaseAPI.events}

	_, err := PublishStagedRelease(context.Background(), PublishOptions{
		Policy:                policy,
		StageDir:              fixture.stageDir,
		ExpectedStageDigest:   fixture.manifest.StageDigest,
		ReleaseClient:         releaseAPI,
		HomebrewTapClient:     tapAPI,
		CleanStagingOnFailure: true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "conflicts with staged digest")
	assert.True(t, releaseAPI.releasesByTag["v0.5.0"].Draft)
	assert.Equal(t, 0, tapAPI.updateCalls)

	// Staging directory must be cleaned on failure when configured.
	_, statErr := os.Stat(fixture.stageDir)
	assert.True(t, os.IsNotExist(statErr))
}

func TestPublishPrereleaseSkipsHomebrew(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	fixture := buildStagedReleaseFixture(t, policy, "v0.5.0-rc.1", testCommitA, bundleFixtureConfig{
		certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0-rc.1",
		issuer:       policy.OIDCIssuer,
		repoURI:      policy.SourceRepositoryURI(),
		commit:       testCommitA,
		runnerEnv:    "github-hosted",
	})

	releaseAPI := newMockReleaseAPI()
	tapAPI := &mockHomebrewTapAPI{events: &releaseAPI.events}

	result, err := PublishStagedRelease(context.Background(), PublishOptions{
		Policy:              policy,
		StageDir:            fixture.stageDir,
		ExpectedStageDigest: fixture.manifest.StageDigest,
		ReleaseClient:       releaseAPI,
		HomebrewTapClient:   tapAPI,
	})
	require.NoError(t, err)
	assert.True(t, result.Prerelease)
	assert.True(t, result.Promoted)
	assert.False(t, result.HomebrewUpdated)
	assert.Equal(t, 0, tapAPI.updateCalls)
}

func TestPublishRefusesTamperedStageOrConflictingTagOrCask(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()

	t.Run("tampered-staged-asset-aborts-before-api-call", func(t *testing.T) {
		t.Parallel()
		fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
			certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
			issuer:       policy.OIDCIssuer,
			repoURI:      policy.SourceRepositoryURI(),
			commit:       testCommitA,
			runnerEnv:    "github-hosted",
		})
		require.NoError(t, os.WriteFile(filepath.Join(fixture.stageDir, "assets", "boveda_0.5.0_linux_amd64.tar.gz"), []byte("tampered"), 0o644))

		releaseAPI := newMockReleaseAPI()
		_, err := PublishStagedRelease(context.Background(), PublishOptions{
			Policy:              policy,
			StageDir:            fixture.stageDir,
			ExpectedStageDigest: fixture.manifest.StageDigest,
			ReleaseClient:       releaseAPI,
		})
		require.Error(t, err)
		assert.Empty(t, releaseAPI.events)
	})

	t.Run("conflicting-remote-tag-commit", func(t *testing.T) {
		t.Parallel()
		fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
			certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
			issuer:       policy.OIDCIssuer,
			repoURI:      policy.SourceRepositoryURI(),
			commit:       testCommitA,
			runnerEnv:    "github-hosted",
		})
		releaseAPI := newMockReleaseAPI()
		releaseAPI.tagCommits["v0.5.0"] = testCommitB

		_, err := PublishStagedRelease(context.Background(), PublishOptions{
			Policy:              policy,
			StageDir:            fixture.stageDir,
			ExpectedStageDigest: fixture.manifest.StageDigest,
			ReleaseClient:       releaseAPI,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "refusing to publish staged commit")
	})

	t.Run("branch-targeted-draft-rejected-when-tag-missing", func(t *testing.T) {
		t.Parallel()
		fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
			certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
			issuer:       policy.OIDCIssuer,
			repoURI:      policy.SourceRepositoryURI(),
			commit:       testCommitA,
			runnerEnv:    "github-hosted",
		})
		releaseAPI := newMockReleaseAPI()
		releaseAPI.releasesByTag["v0.5.0"] = &RemoteRelease{
			ID:              300,
			TagName:         "v0.5.0",
			TargetCommitish: "main",
			Draft:           true,
			Prerelease:      false,
		}

		_, err := PublishStagedRelease(context.Background(), PublishOptions{
			Policy:              policy,
			StageDir:            fixture.stageDir,
			ExpectedStageDigest: fixture.manifest.StageDigest,
			ReleaseClient:       releaseAPI,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must equal staged commit")
		assert.Equal(t, 0, releaseAPI.uploadAttempts)
		assert.True(t, releaseAPI.releasesByTag["v0.5.0"].Draft)
	})

	t.Run("conflicting-homebrew-cask-same-version", func(t *testing.T) {
		t.Parallel()
		fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
			certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
			issuer:       policy.OIDCIssuer,
			repoURI:      policy.SourceRepositoryURI(),
			commit:       testCommitA,
			runnerEnv:    "github-hosted",
		})
		events := []string{}
		tapAPI := &mockHomebrewTapAPI{
			events: &events,
			existing: &RemoteCaskFile{
				Content: []byte("cask \"boveda\" do\n  version \"0.5.0\"\n  # different bytes\nend\n"),
				BlobSHA: "old-sha",
			},
		}
		_, err := PublishStagedHomebrewCask(context.Background(), PublishHomebrewOptions{
			Policy:              policy,
			StageDir:            fixture.stageDir,
			ExpectedStageDigest: fixture.manifest.StageDigest,
			HomebrewTapClient:   tapAPI,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "conflicting bytes")
		assert.Equal(t, 0, tapAPI.updateCalls)
	})
}

func TestGitHubHTTPClientsAgainstMockServer(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	fixture := buildStagedReleaseFixture(t, policy, "v0.5.0", testCommitA, bundleFixtureConfig{
		certIdentity: "https://github.com/cafecito-games/boveda/.github/workflows/release.yml@refs/tags/server/v0.5.0",
		issuer:       policy.OIDCIssuer,
		repoURI:      policy.SourceRepositoryURI(),
		commit:       testCommitA,
		runnerEnv:    "github-hosted",
	})

	var releaseCreated bool
	var releaseDraft = true
	uploadedAssets := make([]githubAssetPayload, 0, 14)
	var caskBytes []byte

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/cafecito-games/boveda/git/ref/tags/v0.5.0":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/cafecito-games/boveda/releases/tags/v0.5.0":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/cafecito-games/boveda/releases":
			_ = json.NewEncoder(w).Encode([]githubReleasePayload{})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/cafecito-games/boveda/releases":
			releaseCreated = true
			_ = json.NewEncoder(w).Encode(githubReleasePayload{
				ID:              42,
				TagName:         "v0.5.0",
				Name:            "v0.5.0",
				TargetCommitish: testCommitA,
				Draft:           true,
				Prerelease:      false,
				UploadURL:       server.URL + "/upload/42{?name}",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/cafecito-games/boveda/releases/42/assets":
			_ = json.NewEncoder(w).Encode(uploadedAssets)
		case r.Method == http.MethodPost && r.URL.Path == "/upload/42":
			body, _ := io.ReadAll(r.Body)
			asset := githubAssetPayload{
				ID:     int64(len(uploadedAssets) + 1),
				Name:   r.URL.Query().Get("name"),
				Digest: "sha256:" + SHA256Bytes(body),
				Size:   int64(len(body)),
			}
			uploadedAssets = append(uploadedAssets, asset)
			_ = json.NewEncoder(w).Encode(asset)
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/cafecito-games/boveda/releases/42":
			releaseDraft = false
			_ = json.NewEncoder(w).Encode(githubReleasePayload{
				ID:              42,
				TagName:         "v0.5.0",
				Name:            "v0.5.0",
				TargetCommitish: testCommitA,
				Draft:           false,
				Prerelease:      false,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/cafecito-games/homebrew-tap/contents/Casks/boveda.rb":
			if len(caskBytes) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"sha":      "blob-1",
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString(caskBytes),
			})
		case r.Method == http.MethodPut && r.URL.Path == "/repos/cafecito-games/homebrew-tap/contents/Casks/boveda.rb":
			var req struct {
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			caskBytes, _ = base64.StdEncoding.DecodeString(req.Content)
			_ = json.NewEncoder(w).Encode(map[string]any{"content": map[string]string{"sha": "blob-2"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	releaseClient := NewGitHubReleaseClient("cafecito-games/boveda", "test-token")
	releaseClient.BaseAPIURL = server.URL
	releaseClient.HTTPClient = server.Client()

	tapClient := NewGitHubHomebrewTapClient("cafecito-games/homebrew-tap", "test-tap-token")
	tapClient.client.BaseAPIURL = server.URL
	tapClient.client.HTTPClient = server.Client()

	result, err := PublishStagedRelease(context.Background(), PublishOptions{
		Policy:              policy,
		StageDir:            fixture.stageDir,
		ExpectedStageDigest: fixture.manifest.StageDigest,
		ReleaseClient:       releaseClient,
		HomebrewTapClient:   tapClient,
	})
	require.NoError(t, err)
	assert.True(t, releaseCreated)
	assert.False(t, releaseDraft)
	assert.True(t, result.Promoted)
	assert.True(t, result.HomebrewUpdated)
	assert.Len(t, uploadedAssets, 14)
	assert.Contains(t, string(caskBytes), `version "0.5.0"`)
}

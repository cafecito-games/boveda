// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package model_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/model"
)

func TestValidAction(t *testing.T) {
	validActions := []model.Action{
		model.ActionList,
		model.ActionRead,
		model.ActionWrite,
		model.ActionDelete,
		model.ActionAdmin,
		model.ActionAll,
	}
	for _, action := range validActions {
		assert.True(t, model.ValidAction(action), "expected action %q to be valid", action)
	}

	for _, invalid := range []model.Action{"", "exec", "READ", "list,read"} {
		assert.False(t, model.ValidAction(invalid), "expected action %q to be invalid", invalid)
	}
}

func TestSecretRecordLatestVersion(t *testing.T) {
	emptyRecord := &model.SecretRecord{}
	_, ok := emptyRecord.LatestVersion()
	require.False(t, ok, "expected empty SecretRecord to have no latest version")

	record := &model.SecretRecord{
		CurrentVersion: 2,
		Versions: []model.SecretVersion{
			{Version: 1, Value: []byte("v1")},
			{Version: 2, Value: []byte("v2")},
			{Version: 3, Value: []byte("v3")},
		},
	}
	latest, ok := record.LatestVersion()
	require.True(t, ok, "expected latest version to exist")
	assert.Equal(t, 2, latest.Version)
	assert.Equal(t, []byte("v2"), latest.Value)

	fallbackRecord := &model.SecretRecord{
		CurrentVersion: 99,
		Versions: []model.SecretVersion{
			{Version: 1, Value: []byte("first")},
			{Version: 4, Value: []byte("last")},
		},
	}
	fallback, ok := fallbackRecord.LatestVersion()
	require.True(t, ok, "expected fallback version to exist")
	assert.Equal(t, 4, fallback.Version)
}

func TestEncodeDecodeSecretBytes(t *testing.T) {
	t.Run("exact UTF-8 bytes including whitespace and newlines", func(t *testing.T) {
		raw := []byte("  leading and trailing spaces\n\n-----BEGIN KEY-----\nline\n")
		encoded, encoding := model.EncodeSecretBytes(raw)
		assert.Equal(t, model.EncodingUTF8, encoding)
		assert.Equal(t, string(raw), encoded)

		decoded, err := model.DecodeSecretBytes(encoded, encoding)
		require.NoError(t, err)
		assert.Equal(t, raw, decoded)

		decodedDefault, err := model.DecodeSecretBytes(encoded, "")
		require.NoError(t, err)
		assert.Equal(t, raw, decodedDefault)
	})

	t.Run("binary non-UTF8 bytes use base64", func(t *testing.T) {
		raw := []byte{0x00, 0xff, 0xfe, 0x80, 0x01, 0x02}
		encoded, encoding := model.EncodeSecretBytes(raw)
		assert.Equal(t, model.EncodingBase64, encoding)

		decoded, err := model.DecodeSecretBytes(encoded, encoding)
		require.NoError(t, err)
		assert.Equal(t, raw, decoded)
	})

	t.Run("invalid base64 and unsupported encoding fail", func(t *testing.T) {
		_, err := model.DecodeSecretBytes("!!!not-base64!!!", model.EncodingBase64)
		require.ErrorIs(t, err, model.ErrInvalidInput)

		_, err = model.DecodeSecretBytes("hello", model.SecretEncoding("hex"))
		require.ErrorIs(t, err, model.ErrInvalidInput)
	})
}

func TestDigestBytes(t *testing.T) {
	assert.Equal(t, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", model.DigestBytes(nil))
	assert.Equal(t, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", model.DigestBytes([]byte("hello")))
}

func TestIdentitySanitized(t *testing.T) {
	now := time.Now().UTC()
	original := &model.Identity{
		ID:           "id-1",
		Name:         "ci-deployer",
		AuthType:     model.AuthTypeUniversal,
		NetworkScope: model.NetworkScopeAny,
		AllowedCIDRs: []string{"10.0.0.0/8"},
		Policies: []model.PolicyRule{
			{
				Effect:       model.PolicyEffectAllow,
				Projects:     []string{"uzirctl"},
				Environments: []string{"prod"},
				Paths:        []string{"/**"},
				Actions:      []model.Action{model.ActionRead},
			},
		},
		ClientSecrets: []model.ClientSecretRecord{
			{
				ID:        "sec-1",
				Prefix:    "bvd_sec_ab",
				Hash:      "$argon2id$v=19$m=65536,t=1,p=4$salt$secret",
				CreatedAt: now,
			},
		},
		OIDC: &model.OIDCConfig{
			Issuer:   "https://token.actions.githubusercontent.com",
			Audience: "https://boveda.example.com",
			Claims:   map[string][]string{"repository": {"cafecito-games/uzir"}},
		},
	}

	sanitized := original.Sanitized()
	require.Len(t, sanitized.ClientSecrets, 1)
	assert.Empty(t, sanitized.ClientSecrets[0].Hash)
	assert.NotEmpty(t, original.ClientSecrets[0].Hash, "sanitizing must not mutate original identity")

	sanitized.AllowedCIDRs[0] = "192.168.0.0/16"
	sanitized.OIDC.Claims["repository"][0] = "other/repo"
	assert.Equal(t, "10.0.0.0/8", original.AllowedCIDRs[0], "mutating sanitized CIDRs affected original")
	assert.Equal(t, "cafecito-games/uzir", original.OIDC.Claims["repository"][0], "mutating sanitized OIDC claims affected original")
}

func TestValidateSlug(t *testing.T) {
	for _, valid := range []string{"a", "uzirctl", "prod-1", "my_project_2", "0-alpha"} {
		require.NoError(t, model.ValidateSlug(valid), "slug %q should be valid", valid)
	}

	invalidCases := []string{
		"",
		"-leading-dash",
		"_leading-underscore",
		"UpperCase",
		"has space",
		"has/slash",
		"has.dot",
		strings.Repeat("a", 65),
	}
	for _, invalid := range invalidCases {
		assert.ErrorIs(t, model.ValidateSlug(invalid), model.ErrInvalidInput, "slug %q should fail with ErrInvalidInput", invalid)
	}
}

func TestValidateSecretName(t *testing.T) {
	for _, valid := range []string{"DATABASE_URL", "tls.key", "my-secret", "spaces allowed"} {
		require.NoError(t, model.ValidateSecretName(valid), "secret name %q should be valid", valid)
	}

	invalidCases := []string{
		"",
		".",
		"..",
		"bad/name",
		"bad\\name",
		"null\x00byte",
		"control\nchar",
		"del\x7fchar",
		strings.Repeat("x", 257),
	}
	for _, invalid := range invalidCases {
		assert.ErrorIs(t, model.ValidateSecretName(invalid), model.ErrInvalidInput, "secret name %q should fail with ErrInvalidInput", invalid)
	}
}

func TestNormalizeFolderPathAndHierarchy(t *testing.T) {
	cases := []struct {
		raw      string
		expected string
	}{
		{raw: "", expected: "/"},
		{raw: "/", expected: "/"},
		{raw: "  /  ", expected: "/"},
		{raw: "deploy", expected: "/deploy"},
		{raw: "/deploy/", expected: "/deploy"},
		{raw: "/control/nodes/latte/", expected: "/control/nodes/latte"},
	}

	for _, testCase := range cases {
		normalized, err := model.NormalizeFolderPath(testCase.raw)
		require.NoError(t, err, "NormalizeFolderPath(%q)", testCase.raw)
		assert.Equal(t, testCase.expected, normalized, "NormalizeFolderPath(%q)", testCase.raw)
	}

	invalidPaths := []string{
		"/a//b",
		"/a/./b",
		"/a/../b",
		"/a\\b",
		"/a\x00b",
		"/a\nb",
		"/" + strings.Repeat("a", 513),
	}
	for _, invalid := range invalidPaths {
		_, err := model.NormalizeFolderPath(invalid)
		require.ErrorIs(t, err, model.ErrInvalidInput, "path %q should fail with ErrInvalidInput", invalid)
	}

	assert.Equal(t, "/", model.ParentFolder("/"))
	assert.Equal(t, "/", model.ParentFolder(""))
	assert.Equal(t, "/", model.ParentFolder("/deploy"))
	assert.Equal(t, "/control/nodes", model.ParentFolder("/control/nodes/latte"))

	assert.Equal(t, []string{"/"}, model.AncestorFolders("/"))
	expectedAncestors := []string{"/", "/control", "/control/nodes", "/control/nodes/latte"}
	assert.Equal(t, expectedAncestors, model.AncestorFolders("/control/nodes/latte"))

	assert.Equal(t, "/TOKEN", model.JoinSecretPath("/", "TOKEN"))
	assert.Equal(t, "/TOKEN", model.JoinSecretPath("", "TOKEN"))
	assert.Equal(t, "/deploy/TOKEN", model.JoinSecretPath("/deploy", "TOKEN"))
	assert.Equal(t, "/deploy/TOKEN", model.JoinSecretPath("/deploy/", "TOKEN"))
}

func TestObjectKeys(t *testing.T) {
	key1 := model.SecretObjectKey("uzirctl", "prod", "/deploy", "GHCR_TOKEN")
	key2 := model.SecretObjectKey("uzirctl", "prod", "/deploy", "GHCR_TOKEN")
	key3 := model.SecretObjectKey("uzirctl", "prod", "/deploy/sub", "GHCR_TOKEN")

	assert.Equal(t, key1, key2, "expected deterministic secret object key")
	assert.NotEqual(t, key1, key3, "expected different folders to produce distinct keys")
	assert.True(t, strings.HasPrefix(key1, "vault/projects/uzirctl/envs/prod/secrets/"), "unexpected secret object key format: %q", key1)
	assert.True(t, strings.HasSuffix(key1, ".enc"), "unexpected secret object key format: %q", key1)

	assert.Equal(t, "vault/projects/uzirctl/meta.enc", model.ProjectMetaObjectKey("uzirctl"))
	assert.Equal(t, "vault/identities/id-123.enc", model.IdentityObjectKey("id-123"))
	assert.Equal(t, "vault/meta/keyring.enc", model.KeyringObjectKey)
	assert.Equal(t, "vault/revocations/tokens.enc", model.RevocationsObjectKey)
}

func TestHTTPStatusForError(t *testing.T) {
	status, code := model.HTTPStatusForError(nil)
	assert.Equal(t, http.StatusOK, status)
	assert.Empty(t, code)

	apiErr := model.NewAPIError(http.StatusTeapot, "custom_code", "custom message", model.ErrInvalidInput)
	assert.Equal(t, "custom message", apiErr.Error())
	require.ErrorIs(t, apiErr, model.ErrInvalidInput)
	status, code = model.HTTPStatusForError(apiErr)
	assert.Equal(t, http.StatusTeapot, status)
	assert.Equal(t, "custom_code", code)

	fallbackErr := &model.APIError{Status: http.StatusBadGateway, Err: errors.New("upstream down")}
	assert.Equal(t, "upstream down", fallbackErr.Error())
	status, code = model.HTTPStatusForError(fallbackErr)
	assert.Equal(t, http.StatusBadGateway, status)
	assert.Equal(t, "error", code)

	codeOnlyErr := &model.APIError{Code: "bare_code"}
	assert.Equal(t, "bare_code", codeOnlyErr.Error())

	sentinelCases := []struct {
		err            error
		expectedStatus int
		expectedCode   string
	}{
		{fmt.Errorf("wrap: %w", model.ErrInvalidInput), http.StatusBadRequest, "invalid_input"},
		{model.ErrUnauthorized, http.StatusUnauthorized, "unauthorized"},
		{model.ErrForbidden, http.StatusForbidden, "forbidden"},
		{model.ErrNotFound, http.StatusNotFound, "not_found"},
		{model.ErrAlreadyExists, http.StatusConflict, "already_exists"},
		{model.ErrVersionConflict, http.StatusConflict, "version_conflict"},
		{model.ErrFolderNotEmpty, http.StatusConflict, "folder_not_empty"},
		{model.ErrRateLimited, http.StatusTooManyRequests, "rate_limited"},
		{errors.New("unexpected"), http.StatusInternalServerError, "internal_error"},
	}

	for _, testCase := range sentinelCases {
		gotStatus, gotCode := model.HTTPStatusForError(testCase.err)
		assert.Equal(t, testCase.expectedStatus, gotStatus, "HTTPStatusForError(%v) status", testCase.err)
		assert.Equal(t, testCase.expectedCode, gotCode, "HTTPStatusForError(%v) code", testCase.err)
	}
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package model_test

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cafecito-games/boveda/internal/model"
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
		if !model.ValidAction(action) {
			t.Errorf("expected action %q to be valid", action)
		}
	}

	for _, invalid := range []model.Action{"", "exec", "READ", "list,read"} {
		if model.ValidAction(invalid) {
			t.Errorf("expected action %q to be invalid", invalid)
		}
	}
}

func TestSecretRecordLatestVersion(t *testing.T) {
	emptyRecord := &model.SecretRecord{}
	if _, ok := emptyRecord.LatestVersion(); ok {
		t.Fatal("expected empty SecretRecord to have no latest version")
	}

	record := &model.SecretRecord{
		CurrentVersion: 2,
		Versions: []model.SecretVersion{
			{Version: 1, Value: []byte("v1")},
			{Version: 2, Value: []byte("v2")},
			{Version: 3, Value: []byte("v3")},
		},
	}
	latest, ok := record.LatestVersion()
	if !ok {
		t.Fatal("expected latest version to exist")
	}
	if latest.Version != 2 || !bytes.Equal(latest.Value, []byte("v2")) {
		t.Fatalf("unexpected latest version: %+v", latest)
	}

	fallbackRecord := &model.SecretRecord{
		CurrentVersion: 99,
		Versions: []model.SecretVersion{
			{Version: 1, Value: []byte("first")},
			{Version: 4, Value: []byte("last")},
		},
	}
	fallback, ok := fallbackRecord.LatestVersion()
	if !ok {
		t.Fatal("expected fallback version to exist")
	}
	if fallback.Version != 4 {
		t.Fatalf("expected fallback version 4, got %d", fallback.Version)
	}
}

func TestEncodeDecodeSecretBytes(t *testing.T) {
	t.Run("exact UTF-8 bytes including whitespace and newlines", func(t *testing.T) {
		raw := []byte("  leading and trailing spaces\n\n-----BEGIN KEY-----\nline\n")
		encoded, encoding := model.EncodeSecretBytes(raw)
		if encoding != model.EncodingUTF8 {
			t.Fatalf("expected utf8 encoding, got %q", encoding)
		}
		if encoded != string(raw) {
			t.Fatalf("expected verbatim string, got %q", encoded)
		}

		decoded, err := model.DecodeSecretBytes(encoded, encoding)
		if err != nil {
			t.Fatalf("DecodeSecretBytes returned error: %v", err)
		}
		if !bytes.Equal(decoded, raw) {
			t.Fatalf("decoded bytes mismatch: got %q want %q", decoded, raw)
		}

		decodedDefault, err := model.DecodeSecretBytes(encoded, "")
		if err != nil {
			t.Fatalf("DecodeSecretBytes with empty encoding failed: %v", err)
		}
		if !bytes.Equal(decodedDefault, raw) {
			t.Fatalf("default decoded bytes mismatch")
		}
	})

	t.Run("binary non-UTF8 bytes use base64", func(t *testing.T) {
		raw := []byte{0x00, 0xff, 0xfe, 0x80, 0x01, 0x02}
		encoded, encoding := model.EncodeSecretBytes(raw)
		if encoding != model.EncodingBase64 {
			t.Fatalf("expected base64 encoding, got %q", encoding)
		}

		decoded, err := model.DecodeSecretBytes(encoded, encoding)
		if err != nil {
			t.Fatalf("DecodeSecretBytes base64 failed: %v", err)
		}
		if !bytes.Equal(decoded, raw) {
			t.Fatalf("binary round-trip mismatch: got %x want %x", decoded, raw)
		}
	})

	t.Run("invalid base64 and unsupported encoding fail", func(t *testing.T) {
		if _, err := model.DecodeSecretBytes("!!!not-base64!!!", model.EncodingBase64); !errors.Is(err, model.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for invalid base64, got %v", err)
		}
		if _, err := model.DecodeSecretBytes("hello", model.SecretEncoding("hex")); !errors.Is(err, model.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for unsupported encoding, got %v", err)
		}
	})
}

func TestDigestBytes(t *testing.T) {
	if got := model.DigestBytes(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("unexpected empty sha256: %s", got)
	}
	if got := model.DigestBytes([]byte("hello")); got != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Fatalf("unexpected hello sha256: %s", got)
	}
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
	if len(sanitized.ClientSecrets) != 1 || sanitized.ClientSecrets[0].Hash != "" {
		t.Fatalf("expected sanitized client secret hash to be empty, got %+v", sanitized.ClientSecrets)
	}
	if original.ClientSecrets[0].Hash == "" {
		t.Fatal("sanitizing must not mutate original identity")
	}

	sanitized.AllowedCIDRs[0] = "192.168.0.0/16"
	sanitized.OIDC.Claims["repository"][0] = "other/repo"
	if original.AllowedCIDRs[0] != "10.0.0.0/8" {
		t.Fatal("mutating sanitized CIDRs affected original")
	}
	if original.OIDC.Claims["repository"][0] != "cafecito-games/uzir" {
		t.Fatal("mutating sanitized OIDC claims affected original")
	}
}

func TestValidateSlug(t *testing.T) {
	for _, valid := range []string{"a", "uzirctl", "prod-1", "my_project_2", "0-alpha"} {
		if err := model.ValidateSlug(valid); err != nil {
			t.Errorf("slug %q should be valid, got %v", valid, err)
		}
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
		if err := model.ValidateSlug(invalid); !errors.Is(err, model.ErrInvalidInput) {
			t.Errorf("slug %q should fail with ErrInvalidInput, got %v", invalid, err)
		}
	}
}

func TestValidateSecretName(t *testing.T) {
	for _, valid := range []string{"DATABASE_URL", "tls.key", "my-secret", "spaces allowed"} {
		if err := model.ValidateSecretName(valid); err != nil {
			t.Errorf("secret name %q should be valid, got %v", valid, err)
		}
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
		if err := model.ValidateSecretName(invalid); !errors.Is(err, model.ErrInvalidInput) {
			t.Errorf("secret name %q should fail with ErrInvalidInput, got %v", invalid, err)
		}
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
		if err != nil {
			t.Fatalf("NormalizeFolderPath(%q) unexpected error: %v", testCase.raw, err)
		}
		if normalized != testCase.expected {
			t.Fatalf("NormalizeFolderPath(%q) = %q, want %q", testCase.raw, normalized, testCase.expected)
		}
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
		if _, err := model.NormalizeFolderPath(invalid); !errors.Is(err, model.ErrInvalidInput) {
			t.Errorf("path %q should fail with ErrInvalidInput, got %v", invalid, err)
		}
	}

	if got := model.ParentFolder("/"); got != "/" {
		t.Fatalf("ParentFolder(/) = %q", got)
	}
	if got := model.ParentFolder(""); got != "/" {
		t.Fatalf("ParentFolder('') = %q", got)
	}
	if got := model.ParentFolder("/deploy"); got != "/" {
		t.Fatalf("ParentFolder(/deploy) = %q", got)
	}
	if got := model.ParentFolder("/control/nodes/latte"); got != "/control/nodes" {
		t.Fatalf("ParentFolder(/control/nodes/latte) = %q", got)
	}

	if got := model.AncestorFolders("/"); !slices.Equal(got, []string{"/"}) {
		t.Fatalf("AncestorFolders(/) = %v", got)
	}
	expectedAncestors := []string{"/", "/control", "/control/nodes", "/control/nodes/latte"}
	if got := model.AncestorFolders("/control/nodes/latte"); !slices.Equal(got, expectedAncestors) {
		t.Fatalf("AncestorFolders mismatch: got %v want %v", got, expectedAncestors)
	}

	if got := model.JoinSecretPath("/", "TOKEN"); got != "/TOKEN" {
		t.Fatalf("JoinSecretPath(/, TOKEN) = %q", got)
	}
	if got := model.JoinSecretPath("", "TOKEN"); got != "/TOKEN" {
		t.Fatalf("JoinSecretPath('', TOKEN) = %q", got)
	}
	if got := model.JoinSecretPath("/deploy", "TOKEN"); got != "/deploy/TOKEN" {
		t.Fatalf("JoinSecretPath(/deploy, TOKEN) = %q", got)
	}
	if got := model.JoinSecretPath("/deploy/", "TOKEN"); got != "/deploy/TOKEN" {
		t.Fatalf("JoinSecretPath(/deploy/, TOKEN) = %q", got)
	}
}

func TestObjectKeys(t *testing.T) {
	key1 := model.SecretObjectKey("uzirctl", "prod", "/deploy", "GHCR_TOKEN")
	key2 := model.SecretObjectKey("uzirctl", "prod", "/deploy", "GHCR_TOKEN")
	key3 := model.SecretObjectKey("uzirctl", "prod", "/deploy/sub", "GHCR_TOKEN")

	if key1 != key2 {
		t.Fatalf("expected deterministic secret object key: %q vs %q", key1, key2)
	}
	if key1 == key3 {
		t.Fatalf("expected different folders to produce distinct keys: %q", key1)
	}
	if !strings.HasPrefix(key1, "vault/projects/uzirctl/envs/prod/secrets/") || !strings.HasSuffix(key1, ".enc") {
		t.Fatalf("unexpected secret object key format: %q", key1)
	}

	if got := model.ProjectMetaObjectKey("uzirctl"); got != "vault/projects/uzirctl/meta.enc" {
		t.Fatalf("unexpected project meta key: %q", got)
	}
	if got := model.IdentityObjectKey("id-123"); got != "vault/identities/id-123.enc" {
		t.Fatalf("unexpected identity key: %q", got)
	}
	if model.KeyringObjectKey != "vault/meta/keyring.enc" {
		t.Fatalf("unexpected keyring key: %q", model.KeyringObjectKey)
	}
	if model.RevocationsObjectKey != "vault/revocations/tokens.enc" {
		t.Fatalf("unexpected revocations key: %q", model.RevocationsObjectKey)
	}
}

func TestHTTPStatusForError(t *testing.T) {
	status, code := model.HTTPStatusForError(nil)
	if status != http.StatusOK || code != "" {
		t.Fatalf("expected 200/'', got %d/%q", status, code)
	}

	apiErr := model.NewAPIError(http.StatusTeapot, "custom_code", "custom message", model.ErrInvalidInput)
	if apiErr.Error() != "custom message" {
		t.Fatalf("unexpected Error(): %q", apiErr.Error())
	}
	if !errors.Is(apiErr, model.ErrInvalidInput) {
		t.Fatal("expected APIError to unwrap ErrInvalidInput")
	}
	status, code = model.HTTPStatusForError(apiErr)
	if status != http.StatusTeapot || code != "custom_code" {
		t.Fatalf("expected 418/custom_code, got %d/%q", status, code)
	}

	fallbackErr := &model.APIError{Status: http.StatusBadGateway, Err: errors.New("upstream down")}
	if fallbackErr.Error() != "upstream down" {
		t.Fatalf("unexpected fallback Error(): %q", fallbackErr.Error())
	}
	status, code = model.HTTPStatusForError(fallbackErr)
	if status != http.StatusBadGateway || code != "error" {
		t.Fatalf("expected 502/error, got %d/%q", status, code)
	}

	codeOnlyErr := &model.APIError{Code: "bare_code"}
	if codeOnlyErr.Error() != "bare_code" {
		t.Fatalf("unexpected code-only Error(): %q", codeOnlyErr.Error())
	}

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
		if gotStatus != testCase.expectedStatus || gotCode != testCase.expectedCode {
			t.Errorf("HTTPStatusForError(%v) = (%d, %q), want (%d, %q)",
				testCase.err, gotStatus, gotCode, testCase.expectedStatus, testCase.expectedCode)
		}
	}
}

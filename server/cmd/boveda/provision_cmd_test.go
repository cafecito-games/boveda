// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func TestIdentityProvisionJSONAndLogin(t *testing.T) {
	harness := newTestHarness(t)
	harness.mustAdmin("", "project", "create", "uzirctl", "--env", "prod", "--json")

	before := time.Now().UTC()
	code, stdout, stderr := harness.runAdmin(
		"",
		"identity", "provision",
		"--name", "boveda-ios-test",
		"--secret-ttl", "24h",
		"--network", "any",
		"--allow", "uzirctl:prod:/**=list,read",
		"--json",
	)
	require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	assert.Empty(t, stderr)

	// Verify exact JSON key set matches the iOS enrollment contract.
	var rawMap map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(stdout), &rawMap), "stdout:\n%s", stdout)
	assert.Len(t, rawMap, 6)
	for _, key := range []string{"v", "url", "identity_id", "client_id", "client_secret", "name"} {
		assert.Contains(t, rawMap, key)
	}
	assert.JSONEq(t, "1", string(rawMap["v"]))

	var payload enrollmentPayload
	require.NoError(t, json.Unmarshal([]byte(stdout), &payload))
	assert.Equal(t, 1, payload.Version)
	assert.Equal(t, "https://boveda.test.local", payload.URL)
	assert.Equal(t, "boveda-ios-test", payload.IdentityID)
	assert.Equal(t, "boveda-ios-test", payload.ClientID)
	assert.Equal(t, "boveda-ios-test", payload.Name)
	assert.True(t, strings.HasPrefix(payload.ClientSecret, "bvd_sec_"), "unexpected client secret %q", payload.ClientSecret)

	// Verify the identity and expiring client secret were persisted on the server.
	identityOut := harness.mustAdmin("", "identity", "get", payload.IdentityID, "--json")
	var identity client.Identity
	require.NoError(t, json.Unmarshal([]byte(identityOut), &identity))
	assert.Equal(t, "boveda-ios-test", identity.Name)
	assert.Equal(t, client.AuthTypeUniversal, identity.AuthType)
	assert.Equal(t, client.NetworkScopeAny, identity.NetworkScope)
	assert.False(t, identity.IsAdmin)
	require.Len(t, identity.Policies, 1)
	require.Len(t, identity.ClientSecrets, 1)
	require.NotNil(t, identity.ClientSecrets[0].ExpiresAt)
	expectedExpiry := before.Add(24 * time.Hour)
	assert.WithinDuration(t, expectedExpiry, *identity.ClientSecrets[0].ExpiresAt, time.Minute)

	// Verify the provisioned credential can log in against the workload listener.
	code, rawToken, loginStderr := harness.run(
		"",
		"--url", harness.workloadURL,
		"auth", "login",
		"--universal",
		"--client-id", payload.ClientID,
		"--client-secret", payload.ClientSecret,
		"--raw",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", loginStderr)
	assert.True(t, strings.HasPrefix(strings.TrimSpace(rawToken), "bvd_tok_"), "unexpected token %q", rawToken)
}

func TestIdentityProvisionQR(t *testing.T) {
	harness := newTestHarness(t)

	workDir := t.TempDir()
	t.Chdir(workDir)

	before := time.Now().UTC()
	code, stdout, stderr := harness.runAdmin(
		"",
		"identity", "provision", "boveda-ios-iphone",
		"--secret-ttl", "15m",
		"--public-url", "https://vault.example.ts.net/",
		"--qr",
	)
	require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)

	// Stdout must contain a valid, non-empty Unicode half-block QR code and no plaintext secret.
	assert.NotEmpty(t, stdout)
	assert.NotContains(t, stdout, "bvd_sec_")
	assert.True(t, strings.ContainsAny(stdout, "█▀▄"), "expected Unicode half-block characters in QR output")

	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	require.GreaterOrEqual(t, len(lines), 10, "expected multi-line QR code")
	expectedWidth := utf8.RuneCountInString(lines[0])
	assert.GreaterOrEqual(t, expectedWidth, 21)
	for _, line := range lines {
		assert.Equal(t, expectedWidth, utf8.RuneCountInString(line), "QR lines must have uniform width")
		for _, ch := range line {
			assert.Contains(t, []rune{'█', '▀', '▄', ' '}, ch, "unexpected rune %q in QR output", ch)
		}
	}

	// Stderr must carry a prominent screenshot/sharing warning and never print the secret.
	assert.Contains(t, stderr, "WARNING:")
	assert.Contains(t, strings.ToLower(stderr), "screenshot")
	assert.Contains(t, stderr, "https://vault.example.ts.net")
	assert.NotContains(t, stderr, "bvd_sec_")

	// Terminal-only: no files may be created in the working directory.
	entries, err := os.ReadDir(workDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "provision --qr must not write any files")

	// Identity and expiring client secret exist on the server.
	identityOut := harness.mustAdmin("", "identity", "get", "boveda-ios-iphone", "--json")
	var identity client.Identity
	require.NoError(t, json.Unmarshal([]byte(identityOut), &identity))
	require.Len(t, identity.ClientSecrets, 1)
	require.NotNil(t, identity.ClientSecrets[0].ExpiresAt)
	assert.WithinDuration(t, before.Add(15*time.Minute), *identity.ClientSecrets[0].ExpiresAt, time.Minute)
}

func TestIdentityProvisionDefaultTextOutput(t *testing.T) {
	harness := newTestHarness(t)

	code, stdout, stderr := harness.runAdmin(
		"",
		"identity", "provision",
		"--name", "boveda-ios-ipad",
		"--secret-ttl", "7d",
	)
	require.Equal(t, exitCodeOK, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
	assert.Empty(t, stderr)
	assert.Contains(t, stdout, "Identity ID:   boveda-ios-ipad")
	assert.Contains(t, stdout, "URL:           https://boveda.test.local")
	assert.Contains(t, stdout, "Client Secret: bvd_sec_")
	assert.Contains(t, stdout, "Expires At:")
}

func TestIdentityProvisionValidationErrors(t *testing.T) {
	harness := newTestHarness(t)

	testCases := []struct {
		name          string
		args          []string
		wantErrSubstr string
	}{
		{
			name:          "missing name",
			args:          []string{"identity", "provision", "--qr"},
			wantErrSubstr: "device identity name is required",
		},
		{
			name:          "conflicting positional and flag name",
			args:          []string{"identity", "provision", "phone-a", "--name", "phone-b"},
			wantErrSubstr: "conflicting identity names",
		},
		{
			name:          "qr combined with json",
			args:          []string{"identity", "provision", "phone-a", "--qr", "--json"},
			wantErrSubstr: "--qr and --json cannot be combined",
		},
		{
			name:          "invalid secret-ttl",
			args:          []string{"identity", "provision", "phone-a", "--secret-ttl", "not-a-duration"},
			wantErrSubstr: "invalid --secret-ttl",
		},
		{
			name:          "zero secret-ttl",
			args:          []string{"identity", "provision", "phone-a", "--secret-ttl", "0s"},
			wantErrSubstr: "duration must be positive",
		},
		{
			name:          "negative secret-ttl",
			args:          []string{"identity", "provision", "phone-a", "--secret-ttl", "-5m"},
			wantErrSubstr: "invalid --secret-ttl",
		},
		{
			name:          "negative token-ttl",
			args:          []string{"identity", "provision", "phone-a", "--token-ttl", "-1m"},
			wantErrSubstr: "--token-ttl and --max-ttl must be non-negative",
		},
		{
			name:          "invalid allow policy",
			args:          []string{"identity", "provision", "phone-a", "--allow", "bad-spec"},
			wantErrSubstr: "invalid --allow",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			code, stdout, stderr := harness.runAdmin("", testCase.args...)
			assert.Equal(t, exitCodeUsage, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, testCase.wantErrSubstr)
		})
	}
}

func TestEnrollmentPayloadAndDescribeSchema(t *testing.T) {
	payload := enrollmentPayload{
		Version:      enrollmentPayloadVersion,
		URL:          "https://boveda.example.ts.net",
		IdentityID:   "boveda-ios-phone",
		ClientID:     "boveda-ios-phone",
		ClientSecret: "bvd_sec_example123",
		Name:         "boveda-ios-phone",
	}

	encoded, err := encodeEnrollmentPayload(payload)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "\n")

	var decoded enrollmentPayload
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	assert.Equal(t, payload, decoded)

	rendered, err := renderTerminalQR(string(encoded))
	require.NoError(t, err)
	assert.NotEmpty(t, rendered)
	assert.True(t, strings.ContainsAny(rendered, "█▀▄"))

	// Verify describe --json exposes `identity provision` with no file-output flag.
	harness := newTestHarness(t)
	code, stdout, stderr := harness.run("", "describe", "--json")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	var schema describeSchema
	require.NoError(t, json.Unmarshal([]byte(stdout), &schema))

	var provisionCmd *commandSchema
	for index := range schema.Commands {
		if schema.Commands[index].Path == "identity" {
			for subIndex := range schema.Commands[index].Subcommands {
				if schema.Commands[index].Subcommands[subIndex].Path == "identity provision" {
					provisionCmd = &schema.Commands[index].Subcommands[subIndex]
					break
				}
			}
		}
	}
	require.NotNil(t, provisionCmd, "expected `identity provision` in describe schema")
	for _, flag := range provisionCmd.Flags {
		assert.NotContains(t, []string{"out", "out-file", "output-file"}, flag.Name, "provision must never expose a file output flag")
	}
}

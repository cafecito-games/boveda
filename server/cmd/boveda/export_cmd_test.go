// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormatINIKeyValueQuoting(t *testing.T) {
	for name, testCase := range map[string]struct {
		value         string
		wantDefault   string
		wantAllQuoted string
	}{
		"url":               {"https://auth.example.com", `key=https://auth.example.com`, `key="https://auth.example.com"`},
		"number-like":       {"1.20", `key=1.20`, `key="1.20"`},
		"empty":             {"", `key=`, `key=""`},
		"inner quote":       {`a"b`, `key="a\"b"`, `key="a\"b"`},
		"backslash":         {`a\b`, `key=a\b`, `key="a\\b"`},
		"line break":        {"a\r\nb", `key="a\r\nb"`, `key="a\r\nb"`},
		"control character": {"a\x07b", "key=a\x07b", `key="a\u0007b"`},
		"non-ASCII":         {"café ☕", "key=café ☕", `key="café ☕"`},
		"invalid UTF-8":     {"a\xffb", "key=a\xffb", "key=\"a\xffb\""},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, testCase.wantDefault, formatINIKeyValue("key", testCase.value, false))
			assert.Equal(t, testCase.wantAllQuoted, formatINIKeyValue("key", testCase.value, true))
		})
	}
}

func TestExportQuoteValuesLeavesMergedLinesAlone(t *testing.T) {
	harness := newTestHarness(t)
	harness.mustAdmin("", "project", "create", "game", "--env", "dev", "--json")
	harness.mustAdmin("", "secret", "set", "--project", "game", "--env", "dev", "--path", "/client", "--value", "https://auth.example.com", "AUTH__BASE_URL", "--json")

	configPath := filepath.Join(t.TempDir(), "game.local.cfg")
	require.NoError(t, os.WriteFile(configPath, []byte("[game]\ndev/capture=true\nauth/base_url=\"stale\"\n"), 0o600))

	arguments := []string{
		"export", "--project", "game", "--env", "dev", "--path", "/client",
		"--format", "ini", "--section", "game", "--key-transform", "lower-slash",
		"--quote-values", "--merge-file", configPath,
	}
	want := "[game]\ndev/capture=true\nauth/base_url=\"https://auth.example.com\"\n"
	assert.Equal(t, want, harness.mustAdmin("", arguments...))

	harness.mustAdmin("", append(arguments, "--out-file", configPath, "--json")...)
	assert.Equal(t, want, harness.mustAdmin("", arguments...), "exporting over its own output must not add quotes")
}

func TestExportQuoteValuesRequiresINI(t *testing.T) {
	harness := newTestHarness(t)
	code, stdout, stderr := harness.runAdmin("", "export", "--project", "game", "--env", "dev", "--format", "dotenv", "--quote-values")
	assert.Equal(t, exitCodeUsage, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "--quote-values requires --format ini")
}

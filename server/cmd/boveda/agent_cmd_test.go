// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/broker"
)

func TestAgentHelpDocumentsPlatformSinkStorage(t *testing.T) {
	harness := newTestHarness(t)
	code, stdout, stderr := harness.run("", "agent", "--help")
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

	assert.NotContains(t, stdout, "writing short-lived tokens to a tmpfs sink", "Short description must not unconditionally claim tmpfs across all platforms")
	assert.Contains(t, stdout, "Linux")
	assert.Contains(t, stdout, "tmpfs")
	assert.Contains(t, stdout, "macOS")
	assert.Contains(t, stdout, "hdiutil")
	assert.Contains(t, stdout, "/Library/LaunchDaemons")
	assert.Contains(t, stdout, "~/Library/LaunchAgents")
}

func TestAgentOnceReportsSinkBackingFilesystem(t *testing.T) {
	harness := newTestHarness(t)
	harness.mustAdmin("",
		"identity", "create", "agent-fs-cli",
		"--id", "agent-fs-cli",
		"--auth-type", "universal",
		"--network", "any",
		"--json",
	)
	secretOut := harness.mustAdmin("", "identity", "secret", "create", "agent-fs-cli", "--description", "agent fs test", "--stdout", "--json")
	var minted struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	require.NoError(t, json.Unmarshal([]byte(secretOut), &minted))

	agentDir := t.TempDir()
	sinkPath := filepath.Join(agentDir, "nested", "agent-token")
	agentConfigPath := filepath.Join(agentDir, "agent.yaml")
	agentYAML := "url: " + harness.workloadURL + "\n" +
		"client_id: " + minted.ClientID + "\n" +
		"client_secret: " + minted.ClientSecret + "\n" +
		"sink_path: " + sinkPath + "\n"
	require.NoError(t, os.WriteFile(agentConfigPath, []byte(agentYAML), 0o600))

	expectedInfo, err := broker.InspectSinkFilesystem(sinkPath)
	require.NoError(t, err)

	t.Run("json output includes sink backing metadata", func(t *testing.T) {
		code, stdout, stderr := harness.run("", "agent", "--config", agentConfigPath, "--once", "--json")
		require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

		var result agentOnceResult
		require.NoError(t, json.Unmarshal([]byte(stdout), &result))
		assert.Equal(t, sinkPath, result.SinkPath)
		assert.Equal(t, expectedInfo.Filesystem, result.SinkFilesystem)
		assert.Equal(t, expectedInfo.StorageClass, result.SinkStorageClass)
		assert.Equal(t, expectedInfo.Volatile, result.SinkVolatile)
		assert.Equal(t, expectedInfo.Warning, result.SinkWarning)

		if !expectedInfo.Volatile {
			assert.NotEmpty(t, result.SinkWarning)
			assert.Contains(t, stderr, expectedInfo.Filesystem)
		}
	})

	t.Run("plain text output reports sink backing filesystem", func(t *testing.T) {
		code, stdout, stderr := harness.run("", "agent", "--config", agentConfigPath, "--once")
		require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)

		assert.Contains(t, stdout, sinkPath)
		assert.Contains(t, stdout, expectedInfo.Filesystem)
		assert.Contains(t, stdout, string(expectedInfo.StorageClass))
		if !expectedInfo.Volatile {
			assert.NotEmpty(t, stderr)
		}
	})
}

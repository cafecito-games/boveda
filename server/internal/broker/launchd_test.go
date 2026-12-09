// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package broker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShippedLaunchdDaemonPlistAndDocs(t *testing.T) {
	t.Parallel()

	launchdDir := filepath.Join("..", "..", "configs", "launchd")
	plistPath := filepath.Join(launchdDir, "games.cafecito.boveda-agent.plist")

	rawBytes, err := os.ReadFile(plistPath)
	require.NoError(t, err, "read shipped launchd plist")
	raw := string(rawBytes)

	assert.Contains(t, raw, `<?xml version="1.0" encoding="UTF-8"?>`)
	assert.Contains(t, raw, `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"`)

	parsed, err := parseApplePlist(rawBytes)
	require.NoError(t, err, "shipped launchd plist must be valid XML property list")

	root, ok := parsed.(map[string]any)
	require.True(t, ok, "plist root must be a <dict>")

	assert.Equal(t, "games.cafecito.boveda-agent", root["Label"])
	assert.Equal(t, "root", root["UserName"], "system LaunchDaemon must run as root to isolate 0400 root:wheel credentials from operator processes")

	groupName, ok := root["GroupName"].(string)
	require.True(t, ok && groupName != "", "LaunchDaemon must declare a dedicated reader GroupName")
	assert.NotEqual(t, "wheel", groupName, "GroupName must be a dedicated reader group, not wheel")
	assert.NotEqual(t, "staff", groupName, "GroupName must be a dedicated reader group, not staff")
	assert.NotEqual(t, "root", groupName, "GroupName must be a dedicated reader group, not root")

	rawArgs, ok := root["ProgramArguments"].([]any)
	require.True(t, ok, "ProgramArguments must be an array")
	args := make([]string, 0, len(rawArgs))
	for _, entry := range rawArgs {
		text, isString := entry.(string)
		require.True(t, isString, "ProgramArguments entries must be strings")
		args = append(args, text)
	}
	require.Equal(t, []string{
		"/usr/local/bin/boveda",
		"agent",
		"--config",
		"/etc/boveda/agent-app.yaml",
	}, args)
	assert.False(t, strings.HasPrefix(args[0], "/Users/"), "ProgramArguments binary must not live under /Users/")
	assert.False(t, strings.HasPrefix(args[0], "/opt/homebrew/"), "root LaunchDaemon must not execute user-writable Homebrew binary directly")

	assert.Equal(t, true, root["RunAtLoad"], "LaunchDaemon must start at boot with RunAtLoad=true")
	assert.Equal(t, true, root["KeepAlive"], "LaunchDaemon must keep the token broker alive")
	assert.Equal(t, "Background", root["ProcessType"])

	umask, ok := root["Umask"].(int64)
	require.True(t, ok, "Umask must be an integer")
	assert.Equal(t, int64(0o027), umask, "Umask must be 23 (octal 0027) so sink files are never world-readable or group-writable")

	throttle, ok := root["ThrottleInterval"].(int64)
	require.True(t, ok && throttle >= 5, "ThrottleInterval should prevent tight restart loops")

	exitTimeout, ok := root["ExitTimeOut"].(int64)
	require.True(t, ok && exitTimeout >= 10, "ExitTimeOut should allow graceful broker shutdown")

	workingDir, ok := root["WorkingDirectory"].(string)
	require.True(t, ok, "WorkingDirectory must be specified")
	assert.Equal(t, "/var/empty", workingDir, "WorkingDirectory should use /var/empty so launchd never fails when /var/run is cleared on boot")

	stdoutPath, ok := root["StandardOutPath"].(string)
	require.True(t, ok && strings.HasPrefix(stdoutPath, "/var/log/"), "StandardOutPath must be an absolute path under /var/log/")
	stderrPath, ok := root["StandardErrorPath"].(string)
	require.True(t, ok && strings.HasPrefix(stderrPath, "/var/log/"), "StandardErrorPath must be an absolute path under /var/log/")

	_, hasEnv := root["EnvironmentVariables"]
	assert.False(t, hasEnv, "LaunchDaemon plist should not embed EnvironmentVariables or secrets")
	assert.NotContains(t, raw, "BOVEDA_CLIENT_SECRET")
	assert.NotContains(t, raw, "BOVEDA_TOKEN")

	readmeBytes, err := os.ReadFile(filepath.Join(launchdDir, "README.md"))
	require.NoError(t, err, "read server/configs/launchd/README.md")
	readme := string(readmeBytes)

	for _, requiredSnippet := range []string{
		"/Library/LaunchDaemons",
		"~/Library/LaunchAgents",
		"0400",
		"root:wheel",
		"hdiutil",
		"launchctl bootstrap system",
		"dseditgroup",
		"Spotlight",
		"/opt/homebrew/bin/boveda",
		"sudo install -d -o root -g boveda-readers -m 0750 /var/run/boveda",
	} {
		assert.Contains(t, readme, requiredSnippet, "launchd README must document %q", requiredSnippet)
	}

	preCreateIdx := strings.Index(readme, "sudo install -d -o root -g boveda-readers -m 0750 /var/run/boveda")
	onceIdx := strings.Index(readme, "sudo /usr/local/bin/boveda agent --config /etc/boveda/agent-app.yaml --once --json")
	require.Greater(t, preCreateIdx, -1)
	require.Greater(t, onceIdx, -1)
	assert.Less(t, preCreateIdx, onceIdx, "README must pre-create /var/run/boveda with root:boveda-readers before running --once as root")
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestAgentSafeWindowsKnownFolderPolicyPathIgnoresEnvOverride(t *testing.T) {
	fakeProgramData := t.TempDir()
	t.Setenv("ProgramData", fakeProgramData)

	resolved, err := defaultAgentSafePolicyPath()
	require.NoError(t, err)
	assert.False(
		t,
		strings.HasPrefix(strings.ToLower(resolved), strings.ToLower(fakeProgramData)),
		"defaultAgentSafePolicyPath must use KnownFolderPath and ignore ProgramData env override (got %q)",
		resolved,
	)
	assert.True(t, strings.HasSuffix(strings.ToLower(resolved), strings.ToLower(filepath.Join("Boveda", "agent-safe.json"))))
}

func TestAgentSafeWindowsWritableDACLRejected(t *testing.T) {
	rootDir := canonicalTempDir(t)
	policyPath := filepath.Join(rootDir, "agent-safe.json")
	require.NoError(t, os.WriteFile(policyPath, []byte(`{"schema_version":1,"exceptions":[]}`), 0o644))

	// Grant Everyone write access explicitly via SDDL and confirm fail-closed rejection.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GWGR;;;WD)")
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(
		policyPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	))

	_, exists, err := readAgentSafePolicyFile(&agentSafeFSConfig{
		policyPath:             policyPath,
		allowCurrentUserWithin: rootDir,
	})
	assert.True(t, exists)
	require.Error(t, err)
	assert.Contains(t, err.Error(), reasonPolicyWritable)
}

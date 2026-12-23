// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAgentSafeUnixNativeOwnershipAndAncestors(t *testing.T) {
	// Native real OS ownership check without allowCurrentUserWithin override.
	tempDir := canonicalTempDir(t)
	policyPath := filepath.Join(tempDir, "agent-safe.json")
	require.NoError(t, os.WriteFile(policyPath, []byte(`{"schema_version":1,"exceptions":[]}`), 0o644))

	if os.Geteuid() != 0 {
		// As a non-root user, a file under t.TempDir() MUST fail native ancestor validation
		// (world-writable /tmp on Linux or non-root owner in /var/folders on macOS).
		_, exists, err := readAgentSafePolicyFile(&agentSafeFSConfig{
			policyPath: policyPath,
		})
		assert.True(t, exists)
		require.Error(t, err)
		assert.True(
			t,
			strings.Contains(err.Error(), reasonPolicyUntrustedOwner) || strings.Contains(err.Error(), reasonPolicyWritable),
			"expected untrusted owner or writable ancestor rejection, got: %v",
			err,
		)

		// Also verify non-root ownership directly on a user-owned directory whose ancestors are root-owned
		// (for example the current workspace directory under /home/<user> or /Users/<user>).
		if wd, wdErr := os.Getwd(); wdErr == nil {
			if resolvedWD, evalErr := filepath.EvalSymlinks(wd); evalErr == nil && resolvedWD != "" {
				wd = resolvedWD
			}
			_, wdExists, wdCheckErr := readAgentSafePolicyFile(&agentSafeFSConfig{
				policyPath: filepath.Join(wd, "agent_safe_unix_test.go"),
			})
			assert.True(t, wdExists)
			require.Error(t, wdCheckErr)
			assert.Contains(t, wdCheckErr.Error(), reasonPolicyUntrustedOwner)
		}

		// Real /etc on Linux and macOS (where /etc -> private/etc is an allowed root-owned OS symlink)
		// must pass native ancestor validation when checking a non-existent file inside /etc.
		missingInEtc := "/etc/boveda-nonexistent-agent-safe-test/agent-safe.json"
		_, exists, err = readAgentSafePolicyFile(&agentSafeFSConfig{
			policyPath: missingInEtc,
		})
		assert.False(t, exists)
		assert.NoError(t, err, "native /etc ancestor walk should succeed on %s", runtime.GOOS)
	}
}

func TestAgentSafeUnixWritableSymlinkAndFileTypeRejection(t *testing.T) {
	rootDir := canonicalTempDir(t)
	require.NoError(t, os.Chmod(rootDir, 0o755))

	t.Run("group_writable_policy_file_rejected", func(t *testing.T) {
		sub := filepath.Join(rootDir, "gw-file")
		require.NoError(t, os.MkdirAll(sub, 0o755))
		require.NoError(t, os.Chmod(sub, 0o755))
		policyPath := filepath.Join(sub, "agent-safe.json")
		require.NoError(t, os.WriteFile(policyPath, []byte(`{"schema_version":1,"exceptions":[]}`), 0o664))
		require.NoError(t, os.Chmod(policyPath, 0o664))

		_, exists, err := readAgentSafePolicyFile(&agentSafeFSConfig{
			policyPath:             policyPath,
			allowCurrentUserWithin: rootDir,
		})
		assert.True(t, exists)
		require.Error(t, err)
		assert.Contains(t, err.Error(), reasonPolicyWritable)
	})

	t.Run("world_writable_ancestor_dir_rejected", func(t *testing.T) {
		sub := filepath.Join(rootDir, "ww-dir")
		require.NoError(t, os.MkdirAll(sub, 0o777))
		require.NoError(t, os.Chmod(sub, 0o777))
		t.Cleanup(func() { _ = os.Chmod(sub, 0o755) })
		policyPath := filepath.Join(sub, "agent-safe.json")
		require.NoError(t, os.WriteFile(policyPath, []byte(`{"schema_version":1,"exceptions":[]}`), 0o644))
		require.NoError(t, os.Chmod(policyPath, 0o644))

		_, exists, err := readAgentSafePolicyFile(&agentSafeFSConfig{
			policyPath:             policyPath,
			allowCurrentUserWithin: rootDir,
		})
		assert.True(t, exists)
		require.Error(t, err)
		assert.Contains(t, err.Error(), reasonPolicyWritable)
	})

	t.Run("symlink_policy_file_rejected", func(t *testing.T) {
		sub := filepath.Join(rootDir, "sym-file")
		require.NoError(t, os.MkdirAll(sub, 0o755))
		realFile := filepath.Join(sub, "real.json")
		require.NoError(t, os.WriteFile(realFile, []byte(`{"schema_version":1,"exceptions":[]}`), 0o644))
		linkPath := filepath.Join(sub, "agent-safe.json")
		require.NoError(t, os.Symlink(realFile, linkPath))

		_, exists, err := readAgentSafePolicyFile(&agentSafeFSConfig{
			policyPath:             linkPath,
			allowCurrentUserWithin: rootDir,
		})
		assert.True(t, exists)
		require.Error(t, err)
		assert.Contains(t, err.Error(), reasonPolicySymlink)
	})

	t.Run("symlink_ancestor_dir_rejected", func(t *testing.T) {
		realDir := filepath.Join(rootDir, "real-dir")
		require.NoError(t, os.MkdirAll(realDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(realDir, "agent-safe.json"), []byte(`{"schema_version":1,"exceptions":[]}`), 0o644))
		linkDir := filepath.Join(rootDir, "link-dir")
		require.NoError(t, os.Symlink(realDir, linkDir))

		_, exists, err := readAgentSafePolicyFile(&agentSafeFSConfig{
			policyPath:             filepath.Join(linkDir, "agent-safe.json"),
			allowCurrentUserWithin: rootDir,
		})
		assert.True(t, exists)
		require.Error(t, err)
		assert.Contains(t, err.Error(), reasonPolicySymlink)
	})

	t.Run("fifo_policy_file_rejected", func(t *testing.T) {
		sub := filepath.Join(rootDir, "fifo-dir")
		require.NoError(t, os.MkdirAll(sub, 0o755))
		fifoPath := filepath.Join(sub, "agent-safe.json")
		require.NoError(t, syscall.Mkfifo(fifoPath, 0o644))

		_, exists, err := readAgentSafePolicyFile(&agentSafeFSConfig{
			policyPath:             fifoPath,
			allowCurrentUserWithin: rootDir,
		})
		assert.True(t, exists)
		require.Error(t, err)
		assert.Contains(t, err.Error(), reasonPolicyInvalid)
	})

	t.Run("symlink_executable_and_working_dir_rejected", func(t *testing.T) {
		binPath, binSHA := buildSyntheticConsumerBinary(t, rootDir)
		symBin := filepath.Join(rootDir, "bin", "consumer-link")
		require.NoError(t, os.Symlink(binPath, symBin))

		_, err := openVerifiedAgentSafeExecutable(symBin, binSHA, &agentSafeFSConfig{
			allowCurrentUserWithin: rootDir,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), reasonExecutableSymlink)

		realWD := filepath.Join(rootDir, "real-wd")
		require.NoError(t, os.MkdirAll(realWD, 0o755))
		symWD := filepath.Join(rootDir, "sym-wd")
		require.NoError(t, os.Symlink(realWD, symWD))
		err = verifyAgentSafeWorkingDir(symWD, &agentSafeFSConfig{
			allowCurrentUserWithin: rootDir,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), reasonWorkingDirUntrusted)
	})

	t.Run("writable_executable_rejected", func(t *testing.T) {
		binPath, binSHA := buildSyntheticConsumerBinary(t, rootDir)
		require.NoError(t, os.Chmod(binPath, 0o775))
		t.Cleanup(func() { _ = os.Chmod(binPath, 0o755) })

		_, err := openVerifiedAgentSafeExecutable(binPath, binSHA, &agentSafeFSConfig{
			allowCurrentUserWithin: rootDir,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), reasonExecutableIntegrity)
	})
}

func TestAgentSafeUnixWriteACLValidationHelpers(t *testing.T) {
	// Cross-platform unit tests for Linux POSIX ACL and macOS ls -led write-ACL parsers.
	raw := make([]byte, 4+3*8)
	binary.LittleEndian.PutUint32(raw[0:4], posixACLXattrVersion2)
	// user_obj: rwx
	binary.LittleEndian.PutUint16(raw[4:6], posixACLTagUserObj)
	binary.LittleEndian.PutUint16(raw[6:8], posixACLPermRead|posixACLPermWrite|posixACLPermExec)
	binary.LittleEndian.PutUint32(raw[8:12], ^uint32(0))
	// user:1000: rw-
	binary.LittleEndian.PutUint16(raw[12:14], posixACLTagUser)
	binary.LittleEndian.PutUint16(raw[14:16], posixACLPermRead|posixACLPermWrite)
	binary.LittleEndian.PutUint32(raw[16:20], 1000)
	// mask: rw-
	binary.LittleEndian.PutUint16(raw[20:22], posixACLTagMask)
	binary.LittleEndian.PutUint16(raw[22:24], posixACLPermRead|posixACLPermWrite)
	binary.LittleEndian.PutUint32(raw[24:28], ^uint32(0))

	ok, reason := validateAgentSafeLinuxWriteACL(raw, binary.LittleEndian, 0)
	assert.False(t, ok)
	assert.Equal(t, reasonPolicyUnsafeACL, reason)

	// Read-only user:1000 ACL is allowed.
	binary.LittleEndian.PutUint16(raw[14:16], posixACLPermRead)
	ok, reason = validateAgentSafeLinuxWriteACL(raw, binary.LittleEndian, 0)
	assert.True(t, ok, "reason=%s", reason)

	// Darwin write ACL is rejected; deny/read-only ACL is allowed.
	darwinUnsafe := "drwxr-xr-x+ 3 root wheel 96 Dec 23 12:00 /etc/boveda\n 0: user:agent allow add_file,write\n"
	ok, reason = validateAgentSafeDarwinWriteACL(darwinUnsafe, []string{"root", "0"})
	assert.False(t, ok)
	assert.Equal(t, reasonPolicyUnsafeACL, reason)

	darwinSafe := "drwxr-xr-x+ 3 root wheel 96 Dec 23 12:00 /etc/boveda\n 0: group:everyone deny delete\n 1: group:staff allow read,list,search\n"
	ok, reason = validateAgentSafeDarwinWriteACL(darwinSafe, []string{"root", "0"})
	assert.True(t, ok, "reason=%s", reason)

	if runtime.GOOS == "darwin" {
		ok, reason := inspectAgentSafeUnixWriteACL("/etc", 0)
		assert.True(t, ok, "reason=%s", reason)
	}
}

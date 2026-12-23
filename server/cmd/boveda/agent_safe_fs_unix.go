// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const defaultUnixAgentSafePolicyPath = "/etc/boveda/agent-safe.json"

type verifiedAgentSafeExecutable struct {
	path   string
	fd     int
	dev    uint64
	ino    uint64
	fsCfg  *agentSafeFSConfig
	closed bool
}

func (v *verifiedAgentSafeExecutable) Close() {
	if v == nil || v.closed {
		return
	}
	v.closed = true
	if v.fd >= 0 {
		_ = unix.Close(v.fd)
		v.fd = -1
	}
}

func (v *verifiedAgentSafeExecutable) reverifyBeforeExec() error {
	if v == nil || v.closed || v.fd < 0 {
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable handle is unavailable")
	}
	if err := validateAgentSafeAncestorsUnix(v.path, v.fsCfg, false); err != nil {
		return err
	}
	var openStat unix.Stat_t
	if err := unix.Fstat(v.fd, &openStat); err != nil {
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable could not be re-verified")
	}
	if openStat.Nlink == 0 {
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable was unlinked before execution")
	}
	info, err := os.Lstat(v.path)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable is no longer accessible")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return newAgentSafeError(exitCodeAuth, reasonExecutableSymlink, "approved executable was replaced with a symlink")
	}
	pathStat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || pathStat == nil {
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable metadata unavailable")
	}
	if uint64(pathStat.Dev) != v.dev || uint64(pathStat.Ino) != v.ino {
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable changed before execution")
	}
	return nil
}

func defaultAgentSafePolicyPath() (string, error) {
	return defaultUnixAgentSafePolicyPath, nil
}

func trustedUnixOwnerForPath(absPath string, cfg *agentSafeFSConfig) (trustedUID uint32, skipCallerWOK bool) {
	if cfg != nil && cfg.allowCurrentUserWithin != "" {
		boundary := filepath.Clean(cfg.allowCurrentUserWithin)
		cleaned := filepath.Clean(absPath)
		if cleaned == boundary || strings.HasPrefix(cleaned, boundary+string(os.PathSeparator)) {
			return uint32(os.Geteuid()), true
		}
	}
	return 0, false
}

func withinTestRootBoundary(absPath string, cfg *agentSafeFSConfig) bool {
	if cfg == nil || cfg.allowCurrentUserWithin == "" {
		return false
	}
	boundary := filepath.Clean(cfg.allowCurrentUserWithin)
	cleaned := filepath.Clean(absPath)
	return cleaned == boundary || strings.HasPrefix(cleaned, boundary+string(os.PathSeparator))
}

func validateAgentSafeAncestorsUnix(absPath string, cfg *agentSafeFSConfig, allowMissing bool) error {
	cleaned := filepath.Clean(absPath)
	var ancestors []string
	current := filepath.Dir(cleaned)
	for {
		if cfg != nil && cfg.allowCurrentUserWithin != "" {
			boundary := filepath.Clean(cfg.allowCurrentUserWithin)
			if !withinTestRootBoundary(current, cfg) {
				break
			}
			ancestors = append(ancestors, current)
			if current == boundary {
				break
			}
		} else {
			ancestors = append(ancestors, current)
			if current == "/" {
				break
			}
		}
		next := filepath.Dir(current)
		if next == current {
			break
		}
		current = next
	}

	seen := make(map[string]struct{}, len(ancestors))
	for index := len(ancestors) - 1; index >= 0; index-- {
		ancestor := ancestors[index]
		if err := validateSingleUnixDirAncestor(ancestor, cfg, allowMissing, seen); err != nil {
			if errors.Is(err, errAgentSafePathMissing) && allowMissing {
				return errAgentSafePathMissing
			}
			return err
		}
	}
	return nil
}

var errAgentSafePathMissing = errors.New("path does not exist")

func validateSingleUnixDirAncestor(ancestor string, cfg *agentSafeFSConfig, allowMissing bool, seen map[string]struct{}) error {
	cleaned := filepath.Clean(ancestor)
	if _, already := seen[cleaned]; already {
		return nil
	}
	seen[cleaned] = struct{}{}

	info, err := os.Lstat(cleaned)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if allowMissing {
				return errAgentSafePathMissing
			}
			return newAgentSafeError(exitCodeAuth, reasonUntrustedPath, "required ancestor directory does not exist")
		}
		return newAgentSafeError(exitCodeAuth, reasonUntrustedPath, "required ancestor directory could not be inspected")
	}

	if info.Mode()&os.ModeSymlink != 0 {
		if !isAllowedSystemSymlink(cleaned, info) {
			return newAgentSafeError(exitCodeAuth, reasonPolicySymlink, "symlink ancestor directory is forbidden")
		}
		// Validate the resolved target of the allowed root-owned OS symlink and its ancestors.
		resolved, evalErr := filepath.EvalSymlinks(cleaned)
		if evalErr != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicySymlink, "system symlink ancestor could not be resolved")
		}
		if err := validateAgentSafeAncestorsUnix(resolved, cfg, allowMissing); err != nil {
			return err
		}
		return validateSingleUnixDirAncestor(resolved, cfg, allowMissing, seen)
	}

	if !info.IsDir() {
		return newAgentSafeError(exitCodeAuth, reasonUntrustedPath, "ancestor path is not a directory")
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return newAgentSafeError(exitCodeAuth, reasonUntrustedPath, "ancestor directory ownership unavailable")
	}

	trustedUID, skipCallerWOK := trustedUnixOwnerForPath(cleaned, cfg)
	if stat.Uid != trustedUID {
		return newAgentSafeError(exitCodeAuth, reasonPolicyUntrustedOwner, "ancestor directory is not owned by a trusted operator account")
	}

	perm := info.Mode().Perm()
	if perm&0o022 != 0 {
		return newAgentSafeError(exitCodeAuth, reasonPolicyWritable, "ancestor directory is group- or world-writable")
	}

	if !skipCallerWOK && os.Geteuid() != 0 {
		if unix.Access(cleaned, unix.W_OK) == nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyWritable, "ancestor directory is writable by the caller")
		}
	}

	if okACL, reason := inspectAgentSafeUnixWriteACL(cleaned, trustedUID); !okACL {
		return newAgentSafeError(exitCodeAuth, reason, "ancestor directory has unsafe or unverifiable ACL")
	}

	return nil
}

func readAgentSafePolicyFile(cfg *agentSafeFSConfig) ([]byte, bool, error) {
	policyPath, err := defaultAgentSafePolicyPath()
	if err != nil {
		return nil, false, newAgentSafeError(exitCodeAuth, reasonPolicyUnverifiable, "operator policy path unavailable")
	}
	if cfg != nil && strings.TrimSpace(cfg.policyPath) != "" {
		policyPath = cfg.policyPath
	}

	absPath, err := validateAbsoluteCleanPolicyPath(policyPath)
	if err != nil {
		return nil, false, newAgentSafeError(exitCodeAuth, reasonPolicyUnverifiable, "operator policy path is invalid")
	}

	if err := validateAgentSafeAncestorsUnix(absPath, cfg, true); err != nil {
		if errors.Is(err, errAgentSafePathMissing) {
			return nil, false, nil
		}
		return nil, true, err
	}

	fd, err := unix.Open(absPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil, false, nil
		case errors.Is(err, unix.ELOOP):
			return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicySymlink, "operator policy file must not be a symlink")
		default:
			return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyUnreadable, "operator policy file could not be opened")
		}
	}
	file := os.NewFile(uintptr(fd), "agent-safe-policy")
	defer func() {
		_ = file.Close()
	}()

	var fileStat unix.Stat_t
	if err := unix.Fstat(fd, &fileStat); err != nil {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyUnreadable, "operator policy metadata unavailable")
	}
	if fileStat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy path must be a regular file")
	}

	trustedUID, skipCallerWOK := trustedUnixOwnerForPath(absPath, cfg)
	if fileStat.Uid != trustedUID {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyUntrustedOwner, "operator policy file is not owned by a trusted operator account")
	}
	if fileStat.Mode&0o022 != 0 {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyWritable, "operator policy file must not be group- or world-writable")
	}
	if !skipCallerWOK && os.Geteuid() != 0 {
		if unix.Access(absPath, unix.W_OK) == nil {
			return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyWritable, "operator policy file must not be writable by the caller")
		}
	}
	if okACL, reason := inspectAgentSafeUnixWriteACL(absPath, trustedUID); !okACL {
		return nil, true, newAgentSafeError(exitCodeAuth, reason, "operator policy file has unsafe or unverifiable ACL")
	}

	data, err := io.ReadAll(io.LimitReader(file, maxAgentSafePolicyBytes+1))
	if err != nil {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyUnreadable, "operator policy file could not be read")
	}
	if len(data) > maxAgentSafePolicyBytes {
		return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy file exceeds maximum allowed size")
	}
	return data, true, nil
}

func verifyAgentSafeWorkingDir(workDir string, cfg *agentSafeFSConfig) error {
	absDir, err := validateAbsoluteCleanPolicyPath(workDir)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirMismatch, "approved working directory path is invalid")
	}

	if err := validateAgentSafeAncestorsUnix(absDir, cfg, false); err != nil {
		return remapWorkingDirError(err)
	}

	fd, err := unix.Open(absDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory must not be a symlink")
		}
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory could not be opened")
	}
	defer func() { _ = unix.Close(fd) }()

	var dirStat unix.Stat_t
	if err := unix.Fstat(fd, &dirStat); err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory metadata unavailable")
	}
	if dirStat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working path is not a directory")
	}

	trustedUID, skipCallerWOK := trustedUnixOwnerForPath(absDir, cfg)
	if dirStat.Uid != trustedUID {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory is not owned by a trusted operator account")
	}
	if dirStat.Mode&0o022 != 0 {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory must not be group- or world-writable")
	}
	if !skipCallerWOK && os.Geteuid() != 0 {
		if unix.Access(absDir, unix.W_OK) == nil {
			return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory must not be writable by the caller")
		}
	}
	if okACL, _ := inspectAgentSafeUnixWriteACL(absDir, trustedUID); !okACL {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory has unsafe or unverifiable ACL")
	}

	cwdInfo, err := os.Stat(".")
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirMismatch, "current working directory could not be inspected")
	}
	cwdStat, ok := cwdInfo.Sys().(*syscall.Stat_t)
	if !ok || cwdStat == nil {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirMismatch, "current working directory metadata unavailable")
	}
	if uint64(cwdStat.Dev) != uint64(dirStat.Dev) || uint64(cwdStat.Ino) != uint64(dirStat.Ino) {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirMismatch, "current working directory does not match operator policy")
	}
	return nil
}

func remapWorkingDirError(err error) error {
	var coded *cliError
	if errors.As(err, &coded) && coded.sanitized {
		return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory failed trust validation")
	}
	return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "approved working directory failed trust validation")
}

func openVerifiedAgentSafeExecutable(execPath, expectedSHA256 string, cfg *agentSafeFSConfig) (*verifiedAgentSafeExecutable, error) {
	absPath, err := validateAbsoluteCleanPolicyPath(execPath)
	if err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "executable path must be absolute and clean")
	}
	if isForbiddenShellWrapper(absPath) {
		return nil, newAgentSafeError(exitCodeAuth, reasonShellWrapperDenied, "shell wrappers are forbidden in agent-safe run")
	}

	if err := validateAgentSafeAncestorsUnix(absPath, cfg, false); err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "executable ancestor directory failed integrity verification")
	}

	fd, err := unix.Open(absPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, newAgentSafeError(exitCodeAuth, reasonExecutableSymlink, "approved executable must not be a symlink")
		}
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable could not be opened")
	}

	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = unix.Close(fd)
		}
	}()

	var fileStat unix.Stat_t
	if err := unix.Fstat(fd, &fileStat); err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable metadata unavailable")
	}
	if fileStat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable must be a regular file")
	}
	if fileStat.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "setuid or setgid executables are forbidden in agent-safe run")
	}
	if fileStat.Mode&0o111 == 0 {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved path is not executable")
	}

	trustedUID, skipCallerWOK := trustedUnixOwnerForPath(absPath, cfg)
	if fileStat.Uid != trustedUID {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable is not owned by a trusted operator account")
	}
	if fileStat.Mode&0o022 != 0 {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable must not be group- or world-writable")
	}
	if !skipCallerWOK && os.Geteuid() != 0 {
		if unix.Access(absPath, unix.W_OK) == nil {
			return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable must not be writable by the caller")
		}
	}
	if okACL, _ := inspectAgentSafeUnixWriteACL(absPath, trustedUID); !okACL {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable has unsafe or unverifiable ACL")
	}

	// Hash the already-open file descriptor and reject shebang scripts (#!).
	dupFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable could not be inspected")
	}
	readFile := os.NewFile(uintptr(dupFD), "agent-safe-exec-read")
	defer func() { _ = readFile.Close() }()

	hasher := sha256.New()
	var header [2]byte
	headerLen := 0
	buf := make([]byte, 32*1024)
	for {
		n, readErr := readFile.Read(buf)
		if n > 0 {
			if headerLen < 2 {
				need := min(2-headerLen, n)
				copy(header[headerLen:], buf[:need])
				headerLen += need
			}
			_, _ = hasher.Write(buf[:n])
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable could not be hashed")
		}
	}

	if headerLen >= 2 && header[0] == '#' && header[1] == '!' {
		return nil, newAgentSafeError(exitCodeAuth, reasonShellWrapperDenied, "interpreted shebang scripts are forbidden in agent-safe run")
	}

	actualDigest := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualDigest), []byte(strings.ToLower(expectedSHA256))) != 1 {
		return nil, newAgentSafeError(exitCodeAuth, reasonExecutableHashMismatch, "approved executable SHA-256 digest mismatch")
	}

	closeOnErr = false
	return &verifiedAgentSafeExecutable{
		path:  absPath,
		fd:    fd,
		dev:   uint64(fileStat.Dev),
		ino:   uint64(fileStat.Ino),
		fsCfg: cfg,
	}, nil
}

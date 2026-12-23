// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package main

import (
	"errors"
	"os"
)

type verifiedAgentSafeExecutable struct{}

func (v *verifiedAgentSafeExecutable) Close() {}

func (v *verifiedAgentSafeExecutable) reverifyBeforeExec() error {
	return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "executable integrity verification is unsupported on this platform")
}

func defaultAgentSafePolicyPath() (string, error) {
	return "/etc/boveda/agent-safe.json", nil
}

func readAgentSafePolicyFile(cfg *agentSafeFSConfig) ([]byte, bool, error) {
	policyPath := "/etc/boveda/agent-safe.json"
	if cfg != nil && cfg.policyPath != "" {
		policyPath = cfg.policyPath
	}
	if _, err := os.Lstat(policyPath); errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return nil, true, newAgentSafeError(exitCodeAuth, reasonPolicyUnverifiable, "operator policy ownership cannot be verified on this platform")
}

func verifyAgentSafeWorkingDir(_ string, _ *agentSafeFSConfig) error {
	return newAgentSafeError(exitCodeAuth, reasonWorkingDirUntrusted, "working directory ownership cannot be verified on this platform")
}

func openVerifiedAgentSafeExecutable(_, _ string, _ *agentSafeFSConfig) (*verifiedAgentSafeExecutable, error) {
	return nil, newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "executable integrity cannot be verified on this platform")
}

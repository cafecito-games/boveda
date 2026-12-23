// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build darwin

package main

import (
	"bytes"
	"context"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
)

func inspectAgentSafeUnixWriteACL(path string, trustedUID uint32) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinACLInspectTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "/bin/ls", "-led", "--", path)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return false, reasonPolicyACLUnavailable
	}

	uidText := strconv.FormatUint(uint64(trustedUID), 10)
	trustedNames := []string{uidText}
	if owner, err := user.LookupId(uidText); err == nil && strings.TrimSpace(owner.Username) != "" {
		trustedNames = append(trustedNames, owner.Username)
	}

	return validateAgentSafeDarwinWriteACL(stdout.String(), trustedNames)
}

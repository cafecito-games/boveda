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
	"time"
)

const darwinACLInspectTimeout = 2 * time.Second

func inspectUnixExtendedACL(path string, ownerUID uint32, _ *uint32, expectedGroupNames []string, isDir bool) (doctorCheckStatus, string) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinACLInspectTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "/bin/ls", "-led", "--", path)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return doctorStatusUnknown, "acl_inspection_unavailable"
	}

	uidText := strconv.FormatUint(uint64(ownerUID), 10)
	ownerNames := []string{uidText}
	if owner, err := user.LookupId(uidText); err == nil && strings.TrimSpace(owner.Username) != "" {
		ownerNames = append(ownerNames, owner.Username)
	}

	return validateDarwinLSOutput(stdout.String(), ownerNames, expectedGroupNames, isDir)
}

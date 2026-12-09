// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build !linux && !darwin && !windows

package credstore

import (
	"errors"
	"io"
	"os"
)

func isTerminalFD(int) bool {
	return false
}

func readPassphraseNoEcho(_ *os.File, _ io.Writer, _ string) (string, error) {
	return "", errors.New("interactive passphrase entry is not supported on this platform")
}

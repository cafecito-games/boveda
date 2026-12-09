// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build windows

package credstore

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

func isTerminalFD(fd int) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(fd), &mode) == nil
}

func readPassphraseNoEcho(file *os.File, stderr io.Writer, prompt string) (string, error) {
	handle := windows.Handle(file.Fd())
	var original uint32
	if err := windows.GetConsoleMode(handle, &original); err != nil {
		return "", fmt.Errorf("read console mode: %w", err)
	}

	updated := original &^ windows.ENABLE_ECHO_INPUT
	updated |= windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(handle, updated); err != nil {
		return "", fmt.Errorf("disable console echo: %w", err)
	}
	defer func() {
		_ = windows.SetConsoleMode(handle, original)
	}()

	_, _ = fmt.Fprint(stderr, prompt)
	line, readErr := readLineFromFile(file)
	_, _ = fmt.Fprintln(stderr)
	if readErr != nil {
		return "", readErr
	}
	return line, nil
}

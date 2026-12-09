// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

//go:build darwin

package credstore

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func isTerminalFD(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	return err == nil
}

func readPassphraseNoEcho(file *os.File, stderr io.Writer, prompt string) (string, error) {
	fd := int(file.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return "", fmt.Errorf("read terminal attributes: %w", err)
	}

	updated := *original
	updated.Lflag &^= unix.ECHO
	updated.Lflag |= unix.ICANON | unix.ISIG
	updated.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, &updated); err != nil {
		return "", fmt.Errorf("disable terminal echo: %w", err)
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TIOCSETA, original)
	}()

	_, _ = fmt.Fprint(stderr, prompt)
	line, readErr := readLineFromFile(file)
	_, _ = fmt.Fprintln(stderr)
	if readErr != nil {
		return "", readErr
	}
	return line, nil
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package credstore

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

func canPromptInteractive(stdin io.Reader) bool {
	file, ok := stdin.(*os.File)
	if !ok || file == nil {
		return false
	}
	return IsTerminalFile(file)
}

// IsTerminalFile reports whether file refers to an interactive terminal device.
func IsTerminalFile(file *os.File) bool {
	if file == nil {
		return false
	}
	return isTerminalFD(int(file.Fd()))
}

func promptInteractivePassphrase(stdin io.Reader, stderr io.Writer, confirm bool) (string, error) {
	file, ok := stdin.(*os.File)
	if !ok || file == nil {
		return "", errors.New("interactive passphrase prompt requires a terminal")
	}
	if stderr == nil {
		stderr = os.Stderr
	}

	first, err := readPassphraseNoEcho(file, stderr, "Enter Boveda vault passphrase: ")
	if err != nil {
		return "", err
	}
	if first == "" {
		return "", errors.New("vault passphrase cannot be empty")
	}
	if !confirm {
		return first, nil
	}

	second, err := readPassphraseNoEcho(file, stderr, "Confirm Boveda vault passphrase: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("vault passphrases do not match")
	}
	return first, nil
}

func readLineFromFile(file *os.File) (string, error) {
	reader := bufio.NewReader(file)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

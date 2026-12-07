// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"io"
	"os"
	"strings"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
	ansiBRed   = "\033[1;31m"
	ansiBGreen = "\033[1;32m"
	ansiBCyan  = "\033[1;36m"
)

type cliPalette struct {
	enabled bool
}

func newCLIPalette(out io.Writer) cliPalette {
	if strings.TrimSpace(os.Getenv("NO_COLOR")) != "" {
		return cliPalette{enabled: false}
	}
	if force := strings.TrimSpace(os.Getenv("CLICOLOR_FORCE")); force != "" && force != "0" {
		return cliPalette{enabled: true}
	}
	file, ok := out.(*os.File)
	if !ok {
		return cliPalette{enabled: false}
	}
	info, err := file.Stat()
	if err != nil {
		return cliPalette{enabled: false}
	}
	return cliPalette{enabled: (info.Mode() & os.ModeCharDevice) != 0}
}

func (p cliPalette) wrap(code, text string) string {
	if !p.enabled || text == "" {
		return text
	}
	return code + text + ansiReset
}

func (p cliPalette) boldGreen(text string) string { return p.wrap(ansiBGreen, text) }
func (p cliPalette) boldRed(text string) string   { return p.wrap(ansiBRed, text) }
func (p cliPalette) boldCyan(text string) string  { return p.wrap(ansiBCyan, text) }
func (p cliPalette) green(text string) string     { return p.wrap(ansiGreen, text) }
func (p cliPalette) red(text string) string       { return p.wrap(ansiRed, text) }
func (p cliPalette) yellow(text string) string    { return p.wrap(ansiYellow, text) }
func (p cliPalette) cyan(text string) string      { return p.wrap(ansiCyan, text) }
func (p cliPalette) bold(text string) string      { return p.wrap(ansiBold, text) }
func (p cliPalette) dim(text string) string       { return p.wrap(ansiDim, text) }

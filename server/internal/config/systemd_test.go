// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type systemdDirective struct {
	section string
	key     string
	value   string
}

type parsedSystemdFile struct {
	raw        string
	sections   map[string]bool
	directives []systemdDirective
}

func parseSystemdFile(t *testing.T, path string) parsedSystemdFile {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err, "read %s", path)

	parsed := parsedSystemdFile{
		raw:      string(data),
		sections: make(map[string]bool),
	}
	currentSection := ""
	for lineNumber, rawLine := range strings.Split(parsed.raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			currentSection = line[1 : len(line)-1]
			require.NotEmpty(t, currentSection, "%s:%d empty section header", path, lineNumber+1)
			parsed.sections[currentSection] = true
			continue
		}
		require.NotEmpty(t, currentSection, "%s:%d directive outside any section: %q", path, lineNumber+1, line)
		key, value, ok := strings.Cut(line, "=")
		require.True(t, ok, "%s:%d expected Key=Value directive, got %q", path, lineNumber+1, line)
		parsed.directives = append(parsed.directives, systemdDirective{
			section: currentSection,
			key:     strings.TrimSpace(key),
			value:   strings.TrimSpace(value),
		})
	}
	return parsed
}

func (f parsedSystemdFile) values(section, key string) []string {
	var out []string
	for _, directive := range f.directives {
		if directive.section == section && directive.key == key {
			out = append(out, directive.value)
		}
	}
	return out
}

func splitExecStart(t *testing.T, execStart string) (binary, args string) {
	t.Helper()
	binary, args, ok := strings.Cut(execStart, " ")
	require.True(t, ok, "expected binary and arguments in ExecStart=%q", execStart)
	return binary, strings.TrimSpace(args)
}

func TestShippedSystemdUnitsAndLinuxbrewDropIns(t *testing.T) {
	systemdDir := filepath.Join("..", "..", "configs", "systemd")

	cases := []struct {
		name         string
		unitFile     string
		dropInFile   string
		expectedArgs string
	}{
		{
			name:         "boveda server",
			unitFile:     "boveda.service",
			dropInFile:   filepath.Join("boveda.service.d", "linuxbrew.conf"),
			expectedArgs: "serve --config /etc/boveda/boveda.yaml",
		},
		{
			name:         "boveda agent template",
			unitFile:     "boveda-agent@.service",
			dropInFile:   filepath.Join("boveda-agent@.service.d", "linuxbrew.conf"),
			expectedArgs: "agent --config /etc/boveda/agent-%i.yaml",
		},
	}

	const linuxbrewPrefix = "/home/linuxbrew/.linuxbrew"
	const linuxbrewBinary = linuxbrewPrefix + "/bin/boveda"

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unitPath := filepath.Join(systemdDir, tc.unitFile)
			unit := parseSystemdFile(t, unitPath)

			assert.True(t, unit.sections["Unit"], "base unit should declare [Unit]")
			assert.True(t, unit.sections["Service"], "base unit should declare [Service]")
			assert.True(t, unit.sections["Install"], "base unit should declare [Install]")

			assert.Equal(t, []string{"yes"}, unit.values("Service", "ProtectHome"),
				"base unit must keep ProtectHome=yes as the secure default")

			baseExecStarts := unit.values("Service", "ExecStart")
			require.Len(t, baseExecStarts, 1, "base unit must declare a single ExecStart")
			baseBin, baseArgs := splitExecStart(t, baseExecStarts[0])
			assert.Equal(t, "/usr/local/bin/boveda", baseBin)
			assert.Equal(t, tc.expectedArgs, baseArgs)
			assert.False(t, strings.HasPrefix(baseBin, "/home/"), "base unit ExecStart must live outside /home")
			assert.False(t, strings.HasPrefix(baseBin, "/root/"), "base unit ExecStart must live outside /root")
			assert.False(t, strings.HasPrefix(baseBin, "/run/user/"), "base unit ExecStart must live outside /run/user")

			dropInRef := filepath.ToSlash(tc.dropInFile)
			assert.Contains(t, unit.raw, dropInRef, "base unit comments should reference its Linuxbrew drop-in")
			assert.Contains(t, unit.raw, linuxbrewBinary, "base unit comments should call out Linuxbrew binary path")

			dropInPath := filepath.Join(systemdDir, tc.dropInFile)
			dropIn := parseSystemdFile(t, dropInPath)

			assert.Equal(t, map[string]bool{"Service": true}, dropIn.sections,
				"Linuxbrew drop-in should only override [Service]")
			assert.Equal(t, []string{"tmpfs"}, dropIn.values("Service", "ProtectHome"),
				"Linuxbrew drop-in must use ProtectHome=tmpfs rather than disabling ProtectHome")
			assert.Equal(t, []string{linuxbrewPrefix}, dropIn.values("Service", "BindReadOnlyPaths"),
				"Linuxbrew drop-in must bind-mount only the Linuxbrew prefix read-only")

			dropInExecStarts := dropIn.values("Service", "ExecStart")
			require.Len(t, dropInExecStarts, 2,
				"Linuxbrew drop-in must clear ExecStart= before setting the replacement ExecStart")
			assert.Empty(t, dropInExecStarts[0],
				"first ExecStart= in drop-in must be empty to reset base unit ExecStart for Type=simple")

			dropInBin, dropInArgs := splitExecStart(t, dropInExecStarts[1])
			assert.Equal(t, linuxbrewBinary, dropInBin)
			assert.Equal(t, baseArgs, dropInArgs,
				"drop-in ExecStart arguments must stay in sync with the base unit")
		})
	}
}

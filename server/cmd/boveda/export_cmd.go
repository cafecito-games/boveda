// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
)

type clientSecretItem = client.SecretItem

type exportOutFileResult struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
	Path        string `json:"path"`
	Format      string `json:"format"`
	SecretCount int    `json:"secret_count"`
	OutFile     string `json:"out_file"`
	Mode        string `json:"mode"`
	MergedFile  string `json:"merged_file,omitempty"`
}

func (app *cliApp) newExportCommand() *cobra.Command {
	var (
		project          string
		env              string
		folderPath       string
		recursive        bool
		format           string
		section          string
		keyTransform     string
		mergeFile        string
		outFile          string
		modeFlag         string
		forceStdout      bool
		allowTracked     bool
		allowUnsafeNames bool
		quoteValues      bool
	)

	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export secrets as dotenv, JSON, INI (with non-destructive merge), or POSIX shell",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
				return usageError("--project and --env are required")
			}

			selectedFormat := strings.ToLower(strings.TrimSpace(format))
			switch selectedFormat {
			case "dotenv", "json", "ini", "shell":
			default:
				return usageError("invalid --format %q: must be dotenv, json, ini, or shell", format)
			}
			if quoteValues && selectedFormat != "ini" {
				return usageError("--quote-values requires --format ini")
			}

			selectedTransform := strings.ToLower(strings.TrimSpace(keyTransform))
			switch selectedTransform {
			case "", "none", "lower-slash":
			default:
				return usageError("invalid --key-transform %q: must be lower-slash or none", keyTransform)
			}

			fileMode, err := parseOctalFileMode(modeFlag, 0o600)
			if err != nil {
				return err
			}

			targetOutFile := strings.TrimSpace(outFile)
			if targetOutFile != "" && !forceStdout {
				if err := refuseGitTrackedPath(targetOutFile, allowTracked); err != nil {
					return err
				}
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			listed, err := apiClient.ListSecrets(cmd.Context(), project, env, folderPath, recursive, true)
			if err != nil {
				return apiError(err)
			}

			items := slices.Clone(listed.Secrets)
			slices.SortFunc(items, func(left, right client.SecretItem) int {
				if byPath := cmp.Compare(left.Path, right.Path); byPath != 0 {
					return byPath
				}
				return cmp.Compare(left.Name, right.Name)
			})

			entries := make([]exportEntry, 0, len(items))
			for _, item := range items {
				rawBytes, decodeErr := item.RawBytes()
				if decodeErr != nil {
					return runtimeError(fmt.Errorf("decode secret %q: %w", item.Name, decodeErr))
				}
				entries = append(entries, exportEntry{
					Key:   transformExportKey(item.Name, selectedTransform),
					Value: string(rawBytes),
				})
			}

			// dotenv and shell output becomes environment variable names in a shell or
			// loader, so their keys must be valid identifiers. JSON and INI keys are
			// quoted or escaped by their own renderers.
			keys := make([]string, 0, len(entries))
			for _, entry := range entries {
				keys = append(keys, entry.Key)
			}
			switch selectedFormat {
			case "dotenv", "shell":
				if err := validateEnvironmentKeys(keys, allowUnsafeNames); err != nil {
					return runtimeError(err)
				}
			case "ini":
				if err := validateINIKeys(keys); err != nil {
					return runtimeError(err)
				}
			}

			var rendered []byte
			switch selectedFormat {
			case "dotenv":
				rendered = renderDotenv(entries)
			case "shell":
				rendered = renderShell(entries)
			case "json":
				rendered, err = renderExportJSON(entries)
				if err != nil {
					return runtimeError(err)
				}
			case "ini":
				var existingData []byte
				if strings.TrimSpace(mergeFile) != "" {
					data, readErr := os.ReadFile(mergeFile)
					if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
						return runtimeError(fmt.Errorf("read --merge-file %q: %w", mergeFile, readErr))
					}
					existingData = data
				}
				rendered = renderINI(entries, strings.TrimSpace(section), existingData, quoteValues)
			}

			if targetOutFile != "" && !forceStdout {
				if err := writeFileAtomic(targetOutFile, rendered, fileMode); err != nil {
					return runtimeError(fmt.Errorf("write export to %q: %w", targetOutFile, err))
				}

				result := exportOutFileResult{
					Project:     project,
					Environment: env,
					Path:        listed.Path,
					Format:      selectedFormat,
					SecretCount: len(entries),
					OutFile:     targetOutFile,
					Mode:        fmt.Sprintf("%04o", fileMode),
					MergedFile:  strings.TrimSpace(mergeFile),
				}
				if app.jsonOutput {
					return app.writeJSON(cmd, result)
				}
				_, _ = fmt.Fprintf(
					cmd.OutOrStdout(),
					"Exported %d secrets (%s) to %s (mode %s)\n",
					result.SecretCount,
					result.Format,
					result.OutFile,
					result.Mode,
				)
				return nil
			}

			if _, err := cmd.OutOrStdout().Write(rendered); err != nil {
				return runtimeError(fmt.Errorf("write export to stdout: %w", err))
			}
			return nil
		},
	}

	flags := cmd.Flags()
	registerScopeFlags(cmd, &project, &env)
	flags.StringVar(&folderPath, "path", "/", "Folder path")
	flags.BoolVar(&recursive, "recursive", false, "Include secrets from nested subfolders")
	flags.StringVar(&format, "format", "dotenv", "Export format (dotenv, json, ini, shell)")
	flags.StringVar(&section, "section", "", "INI section name (used with --format ini)")
	flags.StringVar(&keyTransform, "key-transform", "none", "Key transform (none or lower-slash)")
	flags.StringVar(&mergeFile, "merge-file", "", "Existing INI file whose non-conflicting local keys and sections are preserved")
	flags.BoolVar(&quoteValues, "quote-values", false, "Double-quote every exported INI value, for typed parsers such as Godot ConfigFile (requires --format ini)")
	flags.StringVar(&outFile, "out-file", "", "Write exported file atomically (prints metadata only; refuses git-tracked paths)")
	flags.StringVar(&modeFlag, "mode", "0600", "Octal file permissions used with --out-file")
	flags.BoolVar(&forceStdout, "stdout", false, "Write formatted export to stdout instead of --out-file")
	flags.BoolVar(&allowTracked, "allow-tracked", false, "Allow writing to a git-tracked path (unsafe; off by default)")
	flags.BoolVar(
		&allowUnsafeNames,
		allowUnsafeEnvironmentNamesFlag,
		false,
		"Allow dotenv and shell keys that control loading or runtime behavior, such as LD_PRELOAD (unsafe; off by default)",
	)
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        false,
		SupportsSecureOutput: true,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
		Overrides: []SecurityOverride{
			{
				Description:          "With --stdout, secrets are emitted to stdout even if --out-file is also provided.",
				AllOf:                []SecurityFlagPredicate{flagBool("stdout", true)},
				MutatesState:         false,
				EmitsCredentials:     true,
				RequiresAdmin:        false,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectCredentialAccess},
			},
			{
				Description:          "With --out-file and without --stdout, secrets are written atomically to a local file and stdout prints metadata only.",
				AllOf:                []SecurityFlagPredicate{flagPresent("out-file", true), flagBool("stdout", false)},
				MutatesState:         true,
				EmitsCredentials:     false,
				RequiresAdmin:        false,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskMedium,
				Effects:              []SecurityEffect{EffectCredentialAccess, EffectLocalWrite},
			},
			{
				Description:          "Without --out-file, secrets are emitted directly to stdout.",
				AllOf:                []SecurityFlagPredicate{flagPresent("out-file", false)},
				MutatesState:         false,
				EmitsCredentials:     true,
				RequiresAdmin:        false,
				SupportsSecureOutput: true,
				Risk:                 SecurityRiskHigh,
				Effects:              []SecurityEffect{EffectCredentialAccess},
			},
		},
	})
	return cmd
}

type exportEntry struct {
	Key   string
	Value string
}

func transformExportKey(name, transform string) string {
	switch transform {
	case "lower-slash":
		return strings.ToLower(strings.ReplaceAll(name, "__", "/"))
	default:
		return name
	}
}

func renderDotenv(entries []exportEntry) []byte {
	sorted := sortedExportEntries(entries)
	var buffer bytes.Buffer
	for _, entry := range sorted {
		buffer.WriteString(entry.Key)
		buffer.WriteByte('=')
		if needsDotenvQuoting(entry.Value) {
			buffer.WriteString(strconv.Quote(entry.Value))
		} else {
			buffer.WriteString(entry.Value)
		}
		buffer.WriteByte('\n')
	}
	return buffer.Bytes()
}

func needsDotenvQuoting(value string) bool {
	if value == "" {
		return false
	}
	if strings.TrimSpace(value) != value {
		return true
	}
	return strings.ContainsAny(value, " \t\r\n#\"'$\\`")
}

func renderShell(entries []exportEntry) []byte {
	sorted := sortedExportEntries(entries)
	var buffer bytes.Buffer
	for _, entry := range sorted {
		buffer.WriteString("export ")
		buffer.WriteString(entry.Key)
		buffer.WriteByte('=')
		buffer.WriteString(shellSingleQuote(entry.Value))
		buffer.WriteByte('\n')
	}
	return buffer.Bytes()
}

func shellSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func renderExportJSON(entries []exportEntry) ([]byte, error) {
	mapped := make(map[string]string, len(entries))
	for _, entry := range entries {
		mapped[entry.Key] = entry.Value
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(mapped); err != nil {
		return nil, fmt.Errorf("encode export json: %w", err)
	}
	return buffer.Bytes(), nil
}

type iniSection struct {
	name  string
	lines []string
}

func renderINI(entries []exportEntry, sectionName string, existing []byte, quoteValues bool) []byte {
	sorted := sortedExportEntries(entries)
	managed := make(map[string]string, len(sorted))
	for _, entry := range sorted {
		managed[entry.Key] = entry.Value
	}

	sections := parseINISections(existing)

	targetIndex := -1
	for index := range sections {
		if sections[index].name == sectionName {
			targetIndex = index
			break
		}
	}

	var preservedLines []string
	if targetIndex >= 0 {
		for _, line := range sections[targetIndex].lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				preservedLines = append(preservedLines, line)
				continue
			}
			key, _, hasEquals := strings.Cut(line, "=")
			if hasEquals {
				if _, isManaged := managed[strings.TrimSpace(key)]; isManaged {
					continue
				}
			}
			preservedLines = append(preservedLines, line)
		}
	}

	// Trim trailing blank lines inside the target section before appending managed keys cleanly.
	for len(preservedLines) > 0 && strings.TrimSpace(preservedLines[len(preservedLines)-1]) == "" {
		preservedLines = preservedLines[:len(preservedLines)-1]
	}

	mergedLines := make([]string, 0, len(preservedLines)+len(sorted))
	mergedLines = append(mergedLines, preservedLines...)
	for _, entry := range sorted {
		mergedLines = append(mergedLines, formatINIKeyValue(entry.Key, entry.Value, quoteValues))
	}

	if targetIndex >= 0 {
		sections[targetIndex].lines = mergedLines
	} else {
		sections = append(sections, iniSection{
			name:  sectionName,
			lines: mergedLines,
		})
	}

	var buffer bytes.Buffer
	wroteSection := false
	for _, sec := range sections {
		if sec.name == "" && len(sec.lines) == 0 {
			continue
		}
		if wroteSection {
			buffer.WriteByte('\n')
		}
		if sec.name != "" {
			buffer.WriteByte('[')
			buffer.WriteString(sec.name)
			buffer.WriteString("]\n")
		}
		for _, line := range sec.lines {
			buffer.WriteString(line)
			buffer.WriteByte('\n')
		}
		wroteSection = true
	}

	return buffer.Bytes()
}

func parseINISections(data []byte) []iniSection {
	if len(data) == 0 {
		return nil
	}
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	rawLines := strings.Split(normalized, "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	var sections []iniSection
	currentIndex := -1

	for _, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") && len(trimmed) > 2 {
			name := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			sections = append(sections, iniSection{name: name})
			currentIndex = len(sections) - 1
			continue
		}
		if currentIndex < 0 {
			sections = append(sections, iniSection{name: ""})
			currentIndex = 0
		}
		sections[currentIndex].lines = append(sections[currentIndex].lines, line)
	}
	return sections
}

func formatINIKeyValue(key, value string, quoteValues bool) string {
	if quoteValues {
		return key + "=" + quoteINIValue(value)
	}
	if needsINIQuoting(value) {
		return fmt.Sprintf("%s=%s", key, strconv.Quote(value))
	}
	return fmt.Sprintf("%s=%s", key, value)
}

// quoteINIValue renders value as a double-quoted string literal on one line.
// strconv.Quote is unsuitable because Godot's ConfigFile does not understand its
// \a, \v, and \x escapes. Escaping only ASCII bytes leaves all others unchanged.
func quoteINIValue(value string) string {
	var builder strings.Builder
	builder.Grow(len(value) + 2)
	builder.WriteByte('"')
	for index := range len(value) {
		character := value[index]
		switch {
		case character == '"' || character == '\\':
			builder.WriteByte('\\')
			builder.WriteByte(character)
		case character == '\n':
			builder.WriteString(`\n`)
		case character == '\r':
			builder.WriteString(`\r`)
		case character == '\t':
			builder.WriteString(`\t`)
		case character < 0x20 || character == 0x7f:
			_, _ = fmt.Fprintf(&builder, `\u%04x`, character)
		default:
			builder.WriteByte(character)
		}
	}
	builder.WriteByte('"')
	return builder.String()
}

func needsINIQuoting(value string) bool {
	if value == "" {
		return false
	}
	if strings.TrimSpace(value) != value {
		return true
	}
	return strings.ContainsAny(value, "\r\n\"")
}

func sortedExportEntries(entries []exportEntry) []exportEntry {
	byKey := make(map[string]string, len(entries))
	for _, entry := range entries {
		byKey[entry.Key] = entry.Value
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	result := make([]exportEntry, 0, len(keys))
	for _, key := range keys {
		result = append(result, exportEntry{Key: key, Value: byKey[key]})
	}
	return result
}

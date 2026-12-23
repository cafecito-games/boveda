// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ParseChecksums strictly parses a canonical sha256sum manifest (`<64-hex>  <filename>`).
// It fails closed on empty input, malformed lines, unsafe filenames, or duplicate subjects.
func ParseChecksums(data []byte) (map[string]string, error) {
	if len(data) == 0 {
		return nil, errors.New("checksums manifest is empty")
	}
	if bytes.ContainsRune(data, 0) {
		return nil, errors.New("checksums manifest contains NUL byte")
	}

	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	normalized = strings.TrimSuffix(normalized, "\n")
	if normalized == "" {
		return nil, errors.New("checksums manifest contains no entries")
	}

	lines := strings.Split(normalized, "\n")
	entries := make(map[string]string, len(lines))
	for index, line := range lines {
		lineNumber := index + 1
		if line == "" {
			return nil, fmt.Errorf("checksums manifest line %d is blank", lineNumber)
		}
		digest, subject, ok := strings.Cut(line, "  ")
		if !ok {
			return nil, fmt.Errorf("checksums manifest line %d is malformed (expected '<sha256>  <filename>')", lineNumber)
		}
		if err := ValidateSHA256Hex(digest); err != nil {
			return nil, fmt.Errorf("checksums manifest line %d: %w", lineNumber, err)
		}
		if strings.TrimSpace(subject) != subject {
			return nil, fmt.Errorf("checksums manifest line %d has surrounding whitespace in subject %q", lineNumber, subject)
		}
		if err := validateSafeFilename(subject); err != nil {
			return nil, fmt.Errorf("checksums manifest line %d: %w", lineNumber, err)
		}
		if _, duplicate := entries[subject]; duplicate {
			return nil, fmt.Errorf("checksums manifest contains duplicate subject %q on line %d", subject, lineNumber)
		}
		entries[subject] = digest
	}
	return entries, nil
}

// ValidateChecksumsForVersion verifies that the parsed manifest contains the exact
// expected set of archives, SBOMs, and uniquely named raw binaries for version.
func ValidateChecksumsForVersion(entries map[string]string, policy Policy, version string) error {
	parsedVersion, err := ParseReleaseVersion(version)
	if err != nil {
		return err
	}
	expected := policy.ExpectedManifestSubjects(parsedVersion.Version)
	expectedSet := make(map[string]struct{}, len(expected))
	for _, subject := range expected {
		expectedSet[subject] = struct{}{}
	}

	var missing []string
	for _, subject := range expected {
		digest, ok := entries[subject]
		if !ok {
			missing = append(missing, subject)
			continue
		}
		if err := ValidateSHA256Hex(digest); err != nil {
			return fmt.Errorf("manifest entry %q: %w", subject, err)
		}
	}

	var unexpected []string
	for subject := range entries {
		if _, ok := expectedSet[subject]; !ok {
			unexpected = append(unexpected, subject)
		}
	}
	sort.Strings(unexpected)

	if len(missing) > 0 || len(unexpected) > 0 {
		var parts []string
		if len(missing) > 0 {
			parts = append(parts, fmt.Sprintf("missing subjects: %s", strings.Join(missing, ", ")))
		}
		if len(unexpected) > 0 {
			parts = append(parts, fmt.Sprintf("unexpected subjects: %s", strings.Join(unexpected, ", ")))
		}
		return fmt.Errorf("checksums manifest subject mismatch (%s)", strings.Join(parts, "; "))
	}
	return nil
}

// FormatChecksums renders a deterministic sorted checksums.txt payload.
func FormatChecksums(entries map[string]string) ([]byte, error) {
	if len(entries) == 0 {
		return nil, errors.New("cannot format empty checksums manifest")
	}
	subjects := make([]string, 0, len(entries))
	for subject, digest := range entries {
		if err := validateSafeFilename(subject); err != nil {
			return nil, fmt.Errorf("subject %q: %w", subject, err)
		}
		if err := ValidateSHA256Hex(digest); err != nil {
			return nil, fmt.Errorf("subject %q: %w", subject, err)
		}
		subjects = append(subjects, subject)
	}
	slices.Sort(subjects)

	var builder strings.Builder
	for _, subject := range subjects {
		builder.WriteString(entries[subject])
		builder.WriteString("  ")
		builder.WriteString(subject)
		builder.WriteByte('\n')
	}
	return []byte(builder.String()), nil
}

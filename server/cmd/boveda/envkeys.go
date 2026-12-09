// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// environmentKeyPattern is the portable form of an environment variable name. A name
// outside this set cannot be injected unambiguously: a name containing "=" would split
// into a different variable, and a name containing shell metacharacters would escape
// its assignment when a shell export is sourced.
var environmentKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// unsafeEnvironmentKeys name loader and runtime controls that change which code a child
// process loads or runs. A principal allowed to write a secret must not be able to pick
// one of these names and have it take effect in an operator's child process.
var unsafeEnvironmentKeys = map[string]struct{}{
	"BASHOPTS":                  {},
	"BASH_ENV":                  {},
	"BASH_FUNC":                 {},
	"CDPATH":                    {},
	"CLASSPATH":                 {},
	"ENV":                       {},
	"GCONV_PATH":                {},
	"GEM_HOME":                  {},
	"GEM_PATH":                  {},
	"GLIBC_TUNABLES":            {},
	"IFS":                       {},
	"JAVA_TOOL_OPTIONS":         {},
	"JDK_JAVA_OPTIONS":          {},
	"LOCPATH":                   {},
	"NLSPATH":                   {},
	"NODE_OPTIONS":              {},
	"PATH":                      {},
	"PERL5LIB":                  {},
	"PERL5OPT":                  {},
	"PS4":                       {},
	"PYTHONHOME":                {},
	"PYTHONPATH":                {},
	"PYTHONSTARTUP":             {},
	"PYTHONWARNINGS":            {},
	"RUBYLIB":                   {},
	"RUBYOPT":                   {},
	"SHELLOPTS":                 {},
	"TZDIR":                     {},
	"_JAVA_OPTIONS":             {},
	"NODE_REPL_EXTERNAL_MODULE": {},
}

// unsafeEnvironmentKeyPrefixes cover the dynamic-loader families whose members are too
// numerous and platform-specific to enumerate.
var unsafeEnvironmentKeyPrefixes = []string{"LD_", "DYLD_", "BASH_FUNC_"}

const allowUnsafeEnvironmentNamesFlag = "allow-unsafe-env-names"

// validateEnvironmentKey reports whether key is safe to inject as an environment
// variable name. allowUnsafe keeps the syntactic check but waives the loader and
// runtime deny list for operators who deliberately manage such variables in Boveda.
func validateEnvironmentKey(key string, allowUnsafe bool) error {
	if !environmentKeyPattern.MatchString(key) {
		return fmt.Errorf(
			"environment variable name %q is not a valid identifier: names must match [A-Za-z_][A-Za-z0-9_]*",
			key,
		)
	}
	if allowUnsafe {
		return nil
	}
	upper := strings.ToUpper(key)
	if _, denied := unsafeEnvironmentKeys[upper]; denied {
		return fmt.Errorf(
			"refusing to inject %q: it controls how the child process loads or runs code (pass --%s to override)",
			key,
			allowUnsafeEnvironmentNamesFlag,
		)
	}
	for _, prefix := range unsafeEnvironmentKeyPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return fmt.Errorf(
				"refusing to inject %q: the %s* family controls dynamic loading (pass --%s to override)",
				key,
				prefix,
				allowUnsafeEnvironmentNamesFlag,
			)
		}
	}
	return nil
}

// validateEnvironmentKeys validates every key and rejects duplicates, which can appear
// once a prefix or key transform maps two distinct secret names onto one variable.
func validateEnvironmentKeys(keys []string, allowUnsafe bool) error {
	seen := make(map[string]struct{}, len(keys))
	for _, key := range slices.Sorted(slices.Values(keys)) {
		if err := validateEnvironmentKey(key, allowUnsafe); err != nil {
			return err
		}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("environment variable name %q is produced by more than one secret", key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

// validateINIKey rejects secret names that would be re-read as something other than
// the key they were written as: an embedded "=" splits into a shorter key, and comment
// or section punctuation changes how a parser treats the line.
func validateINIKey(key string) error {
	if strings.TrimSpace(key) != key || key == "" {
		return fmt.Errorf("INI key %q must not be empty or padded with whitespace", key)
	}
	if strings.ContainsAny(key, "=[];#\r\n") {
		return fmt.Errorf("INI key %q contains punctuation that changes how the line is parsed", key)
	}
	return nil
}

func validateINIKeys(keys []string) error {
	seen := make(map[string]struct{}, len(keys))
	for _, key := range slices.Sorted(slices.Values(keys)) {
		if err := validateINIKey(key); err != nil {
			return err
		}
		// Two secrets rendering to one INI key would silently collapse to whichever
		// line is parsed last, so the collision is reported instead.
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("INI key %q is produced by more than one secret", key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

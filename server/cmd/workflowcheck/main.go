// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

// Command workflowcheck audits GitHub Actions workflow definitions for supply-chain
// hygiene that a reviewer cannot reliably enforce by eye:
//
//   - every third-party `uses:` is pinned to a full 40-character commit SHA, so a
//     mutable tag cannot be repointed at other code;
//   - write and OIDC permissions appear only on a job, never at workflow scope, so a
//     job that merely builds cannot push or mint tokens;
//   - `actions/checkout` leaves no credentials in the work tree unless its job
//     declares the write scope that needs them.
//
// It exits non-zero and prints one line per violation.
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var commitSHAPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// writeScopes are the permission values that let a job change state outside its own
// run or obtain a signable identity.
var writeScopes = map[string]struct{}{
	"write":       {},
	"write-all":   {},
	"maintenance": {},
}

type workflow struct {
	Permissions any                    `yaml:"permissions"`
	Jobs        map[string]workflowJob `yaml:"jobs"`
}

type workflowJob struct {
	Permissions any            `yaml:"permissions"`
	Uses        string         `yaml:"uses"`
	Steps       []workflowStep `yaml:"steps"`
}

type workflowStep struct {
	Uses string         `yaml:"uses"`
	With map[string]any `yaml:"with"`
}

func main() {
	directory := flag.String("dir", ".github/workflows", "directory holding workflow definitions")
	flag.Parse()

	paths, err := workflowPaths(*directory)
	if err != nil {
		fmt.Fprintf(os.Stderr, "workflowcheck: %v\n", err)
		os.Exit(2)
	}
	if len(paths) == 0 {
		fmt.Fprintf(os.Stderr, "workflowcheck: no workflow files found under %s\n", *directory)
		os.Exit(2)
	}

	var violations []string
	for _, path := range paths {
		found, err := checkWorkflow(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "workflowcheck: %v\n", err)
			os.Exit(2)
		}
		violations = append(violations, found...)
	}

	if len(violations) > 0 {
		for _, violation := range violations {
			fmt.Fprintln(os.Stderr, violation)
		}
		fmt.Fprintf(os.Stderr, "\nworkflowcheck: %d violation(s)\n", len(violations))
		os.Exit(1)
	}
	fmt.Printf("workflowcheck: %d workflow file(s) pass\n", len(paths))
}

func workflowPaths(directory string) ([]string, error) {
	var paths []string
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if extension := filepath.Ext(path); extension == ".yml" || extension == ".yaml" {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", directory, err)
	}
	sort.Strings(paths)
	return paths, nil
}

func checkWorkflow(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var parsed workflow
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	var violations []string

	for _, scope := range elevatedScopes(parsed.Permissions) {
		violations = append(violations, fmt.Sprintf(
			"%s: workflow-scope permission %q applies to every job; declare it on the job that publishes instead",
			path, scope,
		))
	}

	for _, jobName := range slices.Sorted(maps.Keys(parsed.Jobs)) {
		job := parsed.Jobs[jobName]
		jobCanWrite := len(elevatedScopes(job.Permissions)) > 0

		if violation := checkUses(path, jobName, "uses", job.Uses); violation != "" {
			violations = append(violations, violation)
		}

		for stepIndex, step := range job.Steps {
			location := fmt.Sprintf("step %d", stepIndex+1)
			if violation := checkUses(path, jobName, location, step.Uses); violation != "" {
				violations = append(violations, violation)
			}
			if violation := checkCheckoutCredentials(path, jobName, location, step, jobCanWrite); violation != "" {
				violations = append(violations, violation)
			}
		}
	}

	return violations, nil
}

// elevatedScopes returns the permission keys set to a write-capable value.
func elevatedScopes(permissions any) []string {
	switch typed := permissions.(type) {
	case string:
		if _, elevated := writeScopes[typed]; elevated {
			return []string{"write-all"}
		}
		return nil
	case map[string]any:
		var scopes []string
		for scope, value := range typed {
			stringValue, ok := value.(string)
			if !ok {
				continue
			}
			if _, elevated := writeScopes[stringValue]; elevated {
				scopes = append(scopes, fmt.Sprintf("%s: %s", scope, stringValue))
			}
		}
		sort.Strings(scopes)
		return scopes
	default:
		return nil
	}
}

func checkUses(path, jobName, location, uses string) string {
	trimmed := strings.TrimSpace(uses)
	if trimmed == "" {
		return ""
	}
	// A local path references code from this same commit, so there is nothing to pin.
	if strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "docker://") {
		return ""
	}
	_, reference, found := splitActionReference(trimmed)
	if !found {
		return fmt.Sprintf("%s: job %q %s: %q has no version reference", path, jobName, location, trimmed)
	}
	if !commitSHAPattern.MatchString(reference) {
		return fmt.Sprintf(
			"%s: job %q %s: %q is not pinned to a full commit SHA (a tag or branch can be repointed at other code)",
			path, jobName, location, trimmed,
		)
	}
	return ""
}

func checkCheckoutCredentials(path, jobName, location string, step workflowStep, jobCanWrite bool) string {
	action, _, _ := splitActionReference(strings.TrimSpace(step.Uses))
	if action != "actions/checkout" {
		return ""
	}
	if jobCanWrite {
		// A job that publishes needs the credentials it checks out with.
		return ""
	}
	if persist, ok := step.With["persist-credentials"].(bool); ok && !persist {
		return ""
	}
	return fmt.Sprintf(
		"%s: job %q %s: actions/checkout must set persist-credentials: false, because this job declares no write permission",
		path, jobName, location,
	)
}

// splitActionReference splits "owner/repo/path@ref" around the final "@", so a
// reference whose path contains one still yields its version.
func splitActionReference(value string) (action string, reference string, found bool) {
	index := strings.LastIndex(value, "@")
	if index < 0 {
		return value, "", false
	}
	return value[:index], value[index+1:], true
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeWorkflow(t *testing.T, content string) string {
	t.Helper()
	directory := t.TempDir()
	path := filepath.Join(directory, "workflow.yml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestCheckWorkflowAcceptsHardenedDefinition(t *testing.T) {
	t.Parallel()

	path := writeWorkflow(t, `
name: Hardened
permissions:
  contents: read
jobs:
  build:
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      - uses: ./.github/actions/local-thing
      - run: make build
  publish:
    permissions:
      contents: write
      packages: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
      - uses: goreleaser/goreleaser-action@a4f02ab5355a589de60d917a659ce617ed19b3de # v7
`)

	violations, err := checkWorkflow(path)
	require.NoError(t, err)
	assert.Empty(t, violations)
}

func TestCheckWorkflowRejectsMutableActionReferences(t *testing.T) {
	t.Parallel()

	path := writeWorkflow(t, `
name: Unpinned
permissions:
  contents: read
jobs:
  build:
    permissions:
      contents: read
    steps:
      - uses: go-task/setup-task@v2
        with: {}
      - uses: actions/checkout@main
        with:
          persist-credentials: false
      - uses: actions/setup-go
`)

	violations, err := checkWorkflow(path)
	require.NoError(t, err)
	require.Len(t, violations, 3)
	assert.Contains(t, violations[0], "go-task/setup-task@v2")
	assert.Contains(t, violations[0], "not pinned to a full commit SHA")
	assert.Contains(t, violations[1], "actions/checkout@main")
	assert.Contains(t, violations[2], "has no version reference")
}

func TestCheckWorkflowRejectsWorkflowScopeWritePermissions(t *testing.T) {
	t.Parallel()

	path := writeWorkflow(t, `
name: Broad
permissions:
  contents: write
  packages: write
  id-token: write
jobs:
  build:
    steps:
      - run: make build
`)

	violations, err := checkWorkflow(path)
	require.NoError(t, err)
	require.Len(t, violations, 3)
	for _, violation := range violations {
		assert.Contains(t, violation, "workflow-scope permission")
	}

	// write-all as a bare string is the same hazard.
	path = writeWorkflow(t, `
name: WriteAll
permissions: write-all
jobs:
  build:
    steps:
      - run: make build
`)
	violations, err = checkWorkflow(path)
	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Contains(t, violations[0], "write-all")
}

func TestCheckWorkflowRequiresCheckoutCredentialsToBeDropped(t *testing.T) {
	t.Parallel()

	path := writeWorkflow(t, `
name: Credentials
permissions:
  contents: read
jobs:
  build:
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: true
`)

	violations, err := checkWorkflow(path)
	require.NoError(t, err)
	require.Len(t, violations, 2)
	for _, violation := range violations {
		assert.Contains(t, violation, "persist-credentials: false")
	}
}

func TestRepositoryWorkflowsPassTheGate(t *testing.T) {
	t.Parallel()

	// The gate runs against this repository's own workflows, so a change that
	// unpins an action or widens a permission fails the test suite as well as CI.
	paths, err := workflowPaths(filepath.Join("..", "..", "..", ".github", "workflows"))
	require.NoError(t, err)
	require.NotEmpty(t, paths)

	for _, path := range paths {
		violations, err := checkWorkflow(path)
		require.NoError(t, err, "check %s", path)
		assert.Empty(t, violations, "%s has workflow hardening violations", path)
	}
}

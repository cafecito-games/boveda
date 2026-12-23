// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReleaseHelperRequiresValidSubcommand(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	err := run(context.Background(), nil, &stdout)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "usage:")

	err = run(context.Background(), []string{"unknown-cmd"}, &stdout)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown subcommand")
}

func TestReleaseHelperPublishRequiresStageDigestAndToken(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	var stdout bytes.Buffer

	err := run(context.Background(), []string{"publish", "--stage-dir", t.TempDir()}, &stdout)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--expected-stage-digest")

	err = run(context.Background(), []string{"publish", "--stage-dir", t.TempDir(), "--expected-stage-digest", "deadbeef"}, &stdout)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "GITHUB_TOKEN")
}

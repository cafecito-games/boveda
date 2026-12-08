// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cafecito-games/boveda/server/internal/api"
)

type documentSpec struct {
	filename string
	marshal  func() ([]byte, error)
}

func main() {
	outputDirectory := flag.String("out", "../api", "directory for generated OpenAPI YAML documents")
	checkOnly := flag.Bool("check", false, "verify committed OpenAPI YAML documents match generated output without modifying files")
	flag.Parse()

	if err := run(*outputDirectory, *checkOnly); err != nil {
		fmt.Fprintf(os.Stderr, "openapi: %v\n", err)
		os.Exit(1)
	}
}

func run(outputDirectory string, checkOnly bool) error {
	documents := []documentSpec{
		{
			filename: "workload.openapi.yaml",
			marshal:  api.MarshalWorkloadOpenAPIYAML,
		},
		{
			filename: "admin.openapi.yaml",
			marshal:  api.MarshalAdminOpenAPIYAML,
		},
	}

	if !checkOnly {
		if err := os.MkdirAll(outputDirectory, 0o755); err != nil {
			return fmt.Errorf("create output directory %q: %w", outputDirectory, err)
		}
	}

	var drifted []string
	for _, document := range documents {
		generated, err := document.marshal()
		if err != nil {
			return err
		}

		targetPath := filepath.Join(outputDirectory, document.filename)
		if checkOnly {
			existing, readErr := os.ReadFile(targetPath)
			if readErr != nil {
				if errors.Is(readErr, os.ErrNotExist) {
					drifted = append(drifted, fmt.Sprintf("%s (missing)", targetPath))
					continue
				}
				return fmt.Errorf("read %q: %w", targetPath, readErr)
			}
			if !bytes.Equal(existing, generated) {
				drifted = append(drifted, fmt.Sprintf("%s (out of date)", targetPath))
			}
			continue
		}

		if err := os.WriteFile(targetPath, generated, 0o644); err != nil {
			return fmt.Errorf("write %q: %w", targetPath, err)
		}
	}

	if len(drifted) > 0 {
		return fmt.Errorf("OpenAPI documents are out of sync with handlers: %v; run `task openapi` to regenerate", drifted)
	}
	return nil
}

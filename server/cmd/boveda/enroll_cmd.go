// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
)

const maxEnrollmentFileBytes = 64 << 10

func (app *cliApp) newAuthEnrollCommand() *cobra.Command {
	var filePath, profileName string
	var setDefault bool

	cmd := &cobra.Command{
		Use:   "enroll",
		Short: "Verify an enrollment file and save a client profile",
		Long:  "Import a JSON file produced by boveda identity provision --json. The file contains a client secret.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload, err := readEnrollmentFile(filePath)
			if err != nil {
				return err
			}

			name := strings.TrimSpace(profileName)
			if name == "" {
				name = payload.IdentityID
			}
			entry := clientProfile{
				Name:         name,
				URL:          payload.URL,
				ClientID:     payload.ClientID,
				ClientSecret: payload.ClientSecret,
			}

			httpClient := http.Client{}
			if app.httpClient != nil {
				httpClient = *app.httpClient
			}
			httpClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}
			apiClient, err := client.New(entry.URL, client.WithHTTPClient(&httpClient),
				client.WithUniversalAuth(entry.ClientID, entry.ClientSecret))
			if err != nil {
				return usageError("invalid server URL in enrollment file")
			}
			caller, err := apiClient.WhoAmI(cmd.Context())
			if err != nil {
				return apiError(err)
			}
			if caller.IdentityID != payload.IdentityID {
				return usageError("authenticated identity does not match the enrollment file")
			}

			store, err := loadProfileStore()
			if err != nil {
				return runtimeError(err)
			}
			if existing, exists := store.Profiles[name]; exists && existing != entry {
				return usageError("profile %q already exists with different settings; choose another --name", name)
			}
			store.Profiles[name] = entry
			if setDefault || store.DefaultProfile == "" {
				store.DefaultProfile = name
			}
			if err := saveProfileStore(store); err != nil {
				return runtimeError(err)
			}

			isDefault := store.DefaultProfile == name
			if app.jsonOutput {
				return app.writeJSON(cmd, entry.sanitized(isDefault))
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Enrolled profile %q (default=%t)\n", name, isDefault)
			return nil
		},
	}

	cmd.Flags().StringVar(&filePath, "from-file", "", "Path to the JSON enrollment file")
	cmd.Flags().StringVar(&profileName, "name", "", "Local profile name (defaults to the enrolled identity ID)")
	cmd.Flags().BoolVar(&setDefault, "default", false, "Set the enrolled profile as the default")
	_ = cmd.MarkFlagRequired("from-file")
	return cmd
}

func readEnrollmentFile(filePath string) (enrollmentPayload, error) {
	var payload enrollmentPayload
	file, err := os.Open(filePath)
	if err != nil {
		return payload, runtimeError(err)
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, maxEnrollmentFileBytes+1))
	if err != nil {
		return payload, runtimeError(err)
	}
	if len(data) > maxEnrollmentFileBytes {
		return payload, usageError("enrollment file is too large")
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return payload, usageError("enrollment file must contain a JSON object")
	}
	if payload.Version != enrollmentPayloadVersion {
		return payload, usageError("unsupported enrollment version")
	}
	payload.IdentityID = strings.TrimSpace(payload.IdentityID)
	payload.ClientID = strings.TrimSpace(payload.ClientID)
	payload.ClientSecret = strings.TrimSpace(payload.ClientSecret)
	payload.URL = strings.TrimRight(strings.TrimSpace(payload.URL), "/")
	if payload.IdentityID == "" || payload.ClientID == "" || payload.ClientSecret == "" {
		return payload, usageError("enrollment file must contain an identity ID, client ID, and client secret")
	}
	if !validEnrollmentURL(payload.URL) {
		return payload, usageError("enrollment server URL must use HTTPS or loopback HTTP, without credentials, query, or fragment")
	}
	return payload, nil
}

func validEnrollmentURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.ForceQuery || parsed.RawQuery != "" || strings.Contains(rawURL, "#") {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	host := parsed.Hostname()
	return parsed.Scheme == "http" && (strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback())
}

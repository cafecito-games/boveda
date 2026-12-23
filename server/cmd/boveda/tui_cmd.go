// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/cafecito-games/boveda/server/internal/tui"
)

func (app *cliApp) newTUICommand() *cobra.Command {
	var publicURLFlag string

	cmd := &cobra.Command{
		Use:   "tui",
		Short: "Launch the interactive Bubble Tea TUI for secrets, identities, audit, and status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			apiClient, connection, err := app.buildClient(true)
			if err != nil {
				return err
			}

			publicURL := strings.TrimSpace(publicURLFlag)
			if publicURL == "" {
				if status, statusErr := apiClient.Status(cmd.Context()); statusErr == nil && strings.TrimSpace(status.PublicURL) != "" {
					publicURL = status.PublicURL
				} else {
					publicURL = connection.baseURL
				}
			}

			if err := tui.Run(cmd.Context(), tui.NewClientDataSource(apiClient), publicURL); err != nil {
				return apiError(err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&publicURLFlag, "public-url", "", "Public workload URL used for generated OIDC snippets")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         true,
		EmitsCredentials:     true,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskHigh,
		Effects:              []SecurityEffect{EffectAccessChange, EffectCredentialAccess, EffectDestructive, EffectRemoteWrite},
	})
	return cmd
}

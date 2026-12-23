// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func (app *cliApp) newAuditCommand() *cobra.Command {
	auditCmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect secret-free Boveda audit logs (Admin Listener)",
	}

	auditCmd.AddCommand(app.newAuditListCommand())
	return auditCmd
}

func (app *cliApp) newAuditListCommand() *cobra.Command {
	var (
		sinceFlag string
		untilFlag string
		actor     string
		project   string
		action    string
		outcome   string
		limit     int
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "Query structured audit log events",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			now := time.Now().UTC()
			sinceTime, err := parseTimeOrDuration(sinceFlag, now)
			if err != nil {
				return err
			}
			untilTime, err := parseTimeOrDuration(untilFlag, now)
			if err != nil {
				return err
			}
			if limit < 0 {
				return usageError("--limit must be non-negative")
			}

			apiClient, _, err := app.buildClient(true)
			if err != nil {
				return err
			}

			response, err := apiClient.QueryAudit(cmd.Context(), client.AuditFilter{
				Since:   sinceTime,
				Until:   untilTime,
				Actor:   strings.TrimSpace(actor),
				Project: strings.TrimSpace(project),
				Action:  strings.TrimSpace(action),
				Outcome: strings.TrimSpace(outcome),
				Limit:   limit,
			})
			if err != nil {
				return apiError(err)
			}

			if app.jsonOutput {
				return app.writeJSON(cmd, response)
			}

			if len(response.Events) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No audit events matched.")
				return nil
			}

			writer := newTabWriter(cmd.OutOrStdout())
			_, _ = fmt.Fprintln(writer, "TIMESTAMP\tACTOR\tLISTENER\tACTION\tTARGET\tOUTCOME\tDETAIL")
			for _, event := range response.Events {
				actorLabel := firstNonEmpty(event.ActorName, event.ActorID, "-")
				target := formatAuditTarget(event)
				detail := event.Detail
				if detail == "" && event.ErrorCode != "" {
					detail = event.ErrorCode
				}
				_, _ = fmt.Fprintf(
					writer,
					"%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					event.Timestamp.UTC().Format(time.RFC3339),
					actorLabel,
					event.Listener,
					event.Action,
					target,
					event.Outcome,
					detail,
				)
			}
			return runtimeError(writer.Flush())
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&sinceFlag, "since", "24h", "Start of time window (duration like 1h, 24h, 7d, or RFC3339 timestamp)")
	flags.StringVar(&untilFlag, "until", "", "End of time window (duration or RFC3339 timestamp)")
	flags.StringVar(&actor, "actor", "", "Filter by actor ID or name")
	flags.StringVar(&project, "project", "", "Filter by project slug")
	flags.StringVar(&action, "action", "", "Filter by audit action")
	flags.StringVar(&outcome, "outcome", "", "Filter by outcome (allow, deny, error)")
	flags.IntVar(&limit, "limit", 100, "Maximum number of audit events to return")
	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     false,
		RequiresAdmin:        true,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskLow,
		Effects:              []SecurityEffect{EffectMetadataRead},
	})
	return cmd
}

func formatAuditTarget(event client.AuditEvent) string {
	var parts []string
	if event.Project != "" {
		parts = append(parts, event.Project)
	}
	if event.Environment != "" {
		parts = append(parts, event.Environment)
	}
	prefix := strings.Join(parts, "/")
	pathPart := event.Path
	if event.SecretName != "" {
		if pathPart == "" || pathPart == "/" {
			pathPart = "/" + event.SecretName
		} else {
			pathPart = strings.TrimRight(pathPart, "/") + "/" + event.SecretName
		}
	}
	if prefix != "" && pathPart != "" {
		return prefix + ":" + pathPart
	}
	if prefix != "" {
		return prefix
	}
	if pathPart != "" {
		return pathPart
	}
	return "-"
}

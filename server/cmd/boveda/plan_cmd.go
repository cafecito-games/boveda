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

type planModeOptions struct {
	dryRun      bool
	approvePlan string
}

func registerPlanFlags(cmd *cobra.Command, opts *planModeOptions) {
	flags := cmd.Flags()
	flags.BoolVar(&opts.dryRun, "dry-run", false, "Preview the change without applying it and return a short-lived plan ID")
	flags.StringVar(&opts.approvePlan, "approve-plan", "", "Apply a previously previewed plan ID after re-verifying the exact request")
}

func validatePlanModeFlags(cmd *cobra.Command, opts planModeOptions) (dryRun bool, approvePlanID string, err error) {
	approveChanged := cmd.Flags().Changed("approve-plan")
	trimmedPlanID := strings.TrimSpace(opts.approvePlan)
	if opts.dryRun && approveChanged {
		return false, "", usageError("cannot combine --dry-run with --approve-plan")
	}
	if approveChanged && trimmedPlanID == "" {
		return false, "", usageError("--approve-plan requires a non-empty plan ID")
	}
	return opts.dryRun, trimmedPlanID, nil
}

func planModeConflict() SecurityModeConflict {
	return SecurityModeConflict{
		Reason: "cannot combine --dry-run with --approve-plan",
		AllOf:  []SecurityFlagPredicate{flagBool("dry-run", true), flagChanged("approve-plan", true)},
	}
}

func planDryRunOverride(requiresAdmin bool) SecurityOverride {
	return SecurityOverride{
		Description:          "With --dry-run, requests a server-computed redacted preview without modifying vault state.",
		AllOf:                []SecurityFlagPredicate{flagBool("dry-run", true)},
		MutatesState:         false,
		EmitsCredentials:     false,
		RequiresAdmin:        requiresAdmin,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskLow,
		Effects:              []SecurityEffect{EffectMetadataRead},
	}
}

func (app *cliApp) executePlanPreview(cmd *cobra.Command, apiClient *client.Client, request client.PlanRequest) error {
	preview, err := apiClient.CreatePlan(cmd.Context(), request)
	if err != nil {
		return apiError(err)
	}
	if app.jsonOutput {
		return app.writeJSON(cmd, preview)
	}
	writeHumanPlanPreview(cmd, preview)
	return nil
}

func (app *cliApp) executePlanApply(cmd *cobra.Command, apiClient *client.Client, planID string, request client.PlanRequest) error {
	applied, err := apiClient.ApplyPlan(cmd.Context(), planID, request)
	if err != nil {
		return apiError(err)
	}
	if app.jsonOutput {
		return app.writeJSON(cmd, applied)
	}
	writeHumanPlanApply(cmd, applied)
	return nil
}

func writeHumanPlanPreview(cmd *cobra.Command, preview client.PlanResponse) {
	output := cmd.OutOrStdout()
	status := "ready"
	switch {
	case preview.Blocked:
		status = "blocked"
	case preview.NoOp:
		status = "no-op"
	}

	_, _ = fmt.Fprintln(output, "Plan Preview (dry-run — no changes applied)")
	_, _ = fmt.Fprintf(output, "Operation:            %s (%s)\n", preview.Operation, preview.Action)
	_, _ = fmt.Fprintf(output, "Target:               %s\n", preview.Target.Resource)
	_, _ = fmt.Fprintf(output, "Status:               %s\n", status)
	_, _ = fmt.Fprintf(output, "No-Op:                %t\n", preview.NoOp)
	_, _ = fmt.Fprintf(output, "Risk:                 %s\n", preview.Risk)
	_, _ = fmt.Fprintf(output, "Privilege Escalation: %s\n", preview.PrivilegeEscalation)
	_, _ = fmt.Fprintf(output, "Requires Approval:    %t\n", preview.RequiresApproval)
	if preview.PlanID != "" {
		_, _ = fmt.Fprintf(output, "Plan ID:              %s\n", preview.PlanID)
	}
	if preview.ExpiresAt != nil {
		_, _ = fmt.Fprintf(output, "Expires At:           %s\n", preview.ExpiresAt.UTC().Format(time.RFC3339))
	}
	_, _ = fmt.Fprintf(
		output,
		"Affected Counts:      projects=%d environments=%d folders=%d secrets=%d identities=%d\n",
		preview.AffectedCounts.Projects,
		preview.AffectedCounts.Environments,
		preview.AffectedCounts.Folders,
		preview.AffectedCounts.Secrets,
		preview.AffectedCounts.Identities,
	)
	if len(preview.EscalationReasons) > 0 {
		_, _ = fmt.Fprintln(output, "Escalation Reasons:")
		for _, reason := range preview.EscalationReasons {
			_, _ = fmt.Fprintf(output, "  - %s\n", reason)
		}
	}
	if len(preview.BlockedReasons) > 0 {
		_, _ = fmt.Fprintln(output, "Blocked Reasons:")
		for _, reason := range preview.BlockedReasons {
			_, _ = fmt.Fprintf(output, "  - %s\n", reason)
		}
	}
	if len(preview.Changes) == 0 {
		_, _ = fmt.Fprintln(output, "Changes:              none")
		return
	}
	_, _ = fmt.Fprintln(output, "Changes:")
	for _, change := range preview.Changes {
		_, _ = fmt.Fprintf(output, "  - %s\n", formatHumanPlanChange(change))
	}
}

func formatHumanPlanChange(change client.PlanChange) string {
	var parts []string
	header := fmt.Sprintf("[%s] %s", change.Action, change.Field)
	if change.Redacted {
		header += " (redacted)"
	}
	parts = append(parts, header)

	switch {
	case change.Before != "" && change.After != "":
		parts = append(parts, fmt.Sprintf("%s -> %s", change.Before, change.After))
	case change.Before != "":
		parts = append(parts, change.Before)
	case change.After != "":
		parts = append(parts, change.After)
	}
	if change.Detail != "" {
		parts = append(parts, "("+change.Detail+")")
	}
	return strings.Join(parts, ": ")
}

func writeHumanPlanApply(cmd *cobra.Command, applied client.PlanApplyResponse) {
	output := cmd.OutOrStdout()
	replaySuffix := ""
	if applied.Replayed {
		replaySuffix = " [replayed]"
	}
	_, _ = fmt.Fprintf(
		output,
		"Applied plan %s: %s %s (status=%s)%s\n",
		applied.PlanID,
		applied.Action,
		applied.Target.Resource,
		applied.Status,
		replaySuffix,
	)
	if applied.Identity != nil {
		_, _ = fmt.Fprintf(
			output,
			"Identity: %q (id=%s, auth=%s, scope=%s, disabled=%t)\n",
			applied.Identity.Name,
			applied.Identity.ID,
			applied.Identity.AuthType,
			applied.Identity.NetworkScope,
			applied.Identity.Disabled,
		)
	}
	if applied.Secret != nil {
		_, _ = fmt.Fprintf(
			output,
			"Secret:   %s at %s/%s%s (v%d, %d bytes, sha256=%s)\n",
			applied.Secret.Name,
			applied.Secret.Project,
			applied.Secret.Environment,
			applied.Secret.Path,
			applied.Secret.Version,
			applied.Secret.ByteLength,
			applied.Secret.SHA256,
		)
	}
}

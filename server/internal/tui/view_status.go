// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package tui

import (
	"context"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	client "github.com/cafecito-games/boveda/sdk/go"
)

type statusState struct {
	hasVaultStatus bool
	vaultStatus    client.VaultStatusResponse
	hasWhoAmI      bool
	whoAmI         client.WhoAmIResponse
}

func (m *Model) loadStatusCmd() tea.Cmd {
	source := m.dataSource
	return func() tea.Msg {
		if source == nil {
			return statusLoadedMsg{}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		status, err := source.Status(ctx)
		return statusLoadedMsg{status: status, err: err}
	}
}

func (m *Model) loadWhoAmICmd() tea.Cmd {
	source := m.dataSource
	return func() tea.Msg {
		if source == nil {
			return whoAmILoadedMsg{}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		whoAmI, err := source.WhoAmI(ctx)
		return whoAmILoadedMsg{whoAmI: whoAmI, err: err}
	}
}

func (m *Model) handleStatusLoaded(message statusLoadedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		return m, nil
	}
	m.status.vaultStatus = message.status
	m.status.hasVaultStatus = true
	return m, nil
}

func (m *Model) handleWhoAmILoaded(message whoAmILoadedMsg) (tea.Model, tea.Cmd) {
	if message.err != nil {
		if m.activeTab == TabStatus {
			m.lastError = message.err.Error()
		}
		m.loading = false
		return m, nil
	}
	m.status.whoAmI = message.whoAmI
	m.status.hasWhoAmI = true
	return m, nil
}

func (m *Model) handleStatusKey(_ tea.KeyMsg) (tea.Model, tea.Cmd) {
	return m, nil
}

func (m *Model) renderStatus(width, height int) string {
	vaultStatus := m.status.vaultStatus
	// 4 bordered KPI cards (2 border cols each) + 3 space separators = 11 cols.
	cardWidth := max((width-11)/4, 14)

	kpiRow := lipgloss.JoinHorizontal(
		lipgloss.Top,
		m.renderKPICard("Projects", fmt.Sprintf("%d", vaultStatus.ProjectCount), cardWidth),
		" ",
		m.renderKPICard("Environments", fmt.Sprintf("%d", vaultStatus.EnvironmentCount), cardWidth),
		" ",
		m.renderKPICard("Secrets", fmt.Sprintf("%d", vaultStatus.SecretCount), cardWidth),
		" ",
		m.renderKPICard("Identities", fmt.Sprintf("%d", vaultStatus.IdentityCount), cardWidth),
	)

	// 2 bordered detail panels (2 border cols each) + 1 space separator = 5 cols.
	halfWidth := max((width-5)/2, 24)
	rightWidth := max(width-halfWidth-5, 24)
	bodyHeight := max(height-6, 10)

	vaultPanel := m.styles.panelFocused.Width(halfWidth).Height(bodyHeight).Render(m.renderVaultHealthSection(halfWidth - 4))
	callerPanel := m.styles.panel.Width(rightWidth).Height(bodyHeight).Render(m.renderWhoAmISection(max(rightWidth-4, 20)))

	detailsRow := lipgloss.JoinHorizontal(lipgloss.Top, vaultPanel, " ", callerPanel)
	return lipgloss.JoinVertical(lipgloss.Left, kpiRow, detailsRow)
}

func (m *Model) renderKPICard(label, value string, width int) string {
	content := m.styles.kpiLabel.Render(label) + "\n" + m.styles.kpiValue.Render(value)
	return m.styles.kpiCard.Width(width).Render(content)
}

func (m *Model) renderVaultHealthSection(innerWidth int) string {
	lines := []string{
		m.styles.panelTitle.Render("Vault Health & Storage"),
		"",
	}
	if !m.status.hasVaultStatus {
		lines = append(lines, m.styles.muted.Render("Vault status not loaded yet. Press R to refresh."))
		return strings.Join(lines, "\n")
	}

	vaultStatus := m.status.vaultStatus
	lastFlush := "never"
	if vaultStatus.LastAuditFlushAt != nil && !vaultStatus.LastAuditFlushAt.IsZero() {
		lastFlush = formatTimestampShort(*vaultStatus.LastAuditFlushAt)
	}
	publicURL := vaultStatus.PublicURL
	if publicURL == "" {
		publicURL = m.publicURL
	}

	rows := [][2]string{
		{"Version", fallbackDash(vaultStatus.Version)},
		{"Public URL", fallbackDash(publicURL)},
		{"Storage Driver", fallbackDash(vaultStatus.StorageDriver)},
		{"Storage Bucket", fallbackDash(vaultStatus.StorageBucket)},
		{"Storage Prefix", fallbackDash(vaultStatus.StoragePrefix)},
		{"Active KEK ID", fallbackDash(vaultStatus.ActiveKEKID)},
		{"Audit Buffered", fmt.Sprintf("%d events", vaultStatus.AuditBuffered)},
		{"Last Audit Flush", lastFlush},
		{"Uptime", formatDurationSeconds(vaultStatus.UptimeSeconds)},
	}
	for _, row := range rows {
		label := m.styles.fieldLabel.Render(fmt.Sprintf("%-18s", row[0]+":"))
		value := truncateText(row[1], max(innerWidth-20, 10))
		lines = append(lines, label+" "+value)
	}
	return strings.Join(lines, "\n")
}

func (m *Model) renderWhoAmISection(innerWidth int) string {
	lines := []string{
		m.styles.panelTitle.Render("Caller Session (WhoAmI)"),
		"",
	}
	if !m.status.hasWhoAmI {
		lines = append(lines, m.styles.muted.Render("Caller identity not loaded yet. Press R to refresh."))
		return strings.Join(lines, "\n")
	}

	whoAmI := m.status.whoAmI
	expiresAt := "session"
	if whoAmI.ExpiresAt != nil && !whoAmI.ExpiresAt.IsZero() {
		expiresAt = formatTimestampShort(*whoAmI.ExpiresAt)
	}
	role := "standard"
	if whoAmI.IsAdmin {
		role = "admin"
	}

	rows := [][2]string{
		{"Identity Name", fallbackDash(whoAmI.IdentityName)},
		{"Identity ID", fallbackDash(whoAmI.IdentityID)},
		{"Auth Type", fallbackDash(whoAmI.AuthType)},
		{"Auth Method", fallbackDash(whoAmI.AuthMethod)},
		{"Role", role},
		{"Network Scope", fallbackDash(whoAmI.NetworkScope)},
		{"Listener", fallbackDash(whoAmI.Listener)},
		{"Token Expires", expiresAt},
	}
	for _, row := range rows {
		label := m.styles.fieldLabel.Render(fmt.Sprintf("%-16s", row[0]+":"))
		value := truncateText(row[1], max(innerWidth-18, 10))
		lines = append(lines, label+" "+value)
	}

	lines = append(lines, "", m.styles.panelTitle.Render(fmt.Sprintf("Effective Policies (%d)", len(whoAmI.Policies))))
	if len(whoAmI.Policies) == 0 {
		if whoAmI.IsAdmin {
			lines = append(lines, m.styles.muted.Render("  (admin full access)"))
		} else {
			lines = append(lines, m.styles.muted.Render("  (none)"))
		}
	} else {
		for _, rule := range whoAmI.Policies {
			badge := m.styles.okBadge.Render("ALLOW")
			if rule.Effect == client.PolicyEffectDeny {
				badge = m.styles.errorBadge.Render("DENY ")
			}
			spec := fmt.Sprintf("%s:%s:%s = %s",
				strings.Join(rule.Projects, ","),
				strings.Join(rule.Environments, ","),
				strings.Join(rule.Paths, ","),
				strings.Join(rule.Actions, ","),
			)
			lines = append(lines, fmt.Sprintf("  %s %s", badge, truncateText(spec, max(innerWidth-10, 12))))
		}
	}
	return strings.Join(lines, "\n")
}

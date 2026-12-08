// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package tui

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	client "github.com/cafecito-games/boveda/sdk/go"
)

type identitiesState struct {
	items  []client.Identity
	cursor int
}

func newIdentitiesState() identitiesState {
	return identitiesState{}
}

func (state *identitiesState) selected() (client.Identity, bool) {
	if len(state.items) == 0 {
		return client.Identity{}, false
	}
	return state.items[clampIndex(state.cursor, len(state.items))], true
}

func (m *Model) loadIdentitiesCmd() tea.Cmd {
	source := m.dataSource
	return func() tea.Msg {
		if source == nil {
			return identitiesLoadedMsg{}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		response, err := source.ListIdentities(ctx)
		return identitiesLoadedMsg{identities: response.Identities, err: err}
	}
}

func (m *Model) handleIdentitiesLoaded(message identitiesLoadedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		return m, nil
	}
	identities := slices.Clone(message.identities)
	slices.SortFunc(identities, func(left, right client.Identity) int {
		if cmp := strings.Compare(left.Name, right.Name); cmp != 0 {
			return cmp
		}
		return strings.Compare(left.ID, right.ID)
	})
	m.identities.items = identities
	m.identities.cursor = clampIndex(m.identities.cursor, len(identities))
	return m, nil
}

func (m *Model) handleIdentitiesKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch keyMessage.String() {
	case "j", "down":
		if len(m.identities.items) > 0 {
			m.identities.cursor = clampIndex(m.identities.cursor+1, len(m.identities.items))
		}
		return m, nil
	case "k", "up":
		if len(m.identities.items) > 0 {
			m.identities.cursor = clampIndex(m.identities.cursor-1, len(m.identities.items))
		}
		return m, nil
	case "n":
		return m.openCreateIdentityModal()
	case "s":
		return m.mintSelectedIdentitySecret()
	case "g":
		return m.openSnippetModal()
	case "x":
		return m.openRevokeTokensModal()
	case "d":
		return m.openDeleteIdentityModal()
	}
	return m, nil
}

func (m *Model) mintSelectedIdentitySecret() (tea.Model, tea.Cmd) {
	selected, ok := m.identities.selected()
	if !ok {
		m.statusMessage = "No identity selected"
		return m, nil
	}
	if selected.AuthType == client.AuthTypeOIDC {
		m.lastError = "Client secrets are only supported for Universal Auth identities"
		return m, nil
	}
	source := m.dataSource
	identityID := selected.ID
	identityName := selected.Name
	m.loading = true
	return m, func() tea.Msg {
		if source == nil {
			return clientSecretCreatedMsg{identityName: identityName}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		response, err := source.CreateClientSecret(ctx, identityID, client.CreateClientSecretRequest{
			Description: "Minted from boveda tui",
		})
		return clientSecretCreatedMsg{
			identityName: identityName,
			response:     response,
			err:          err,
		}
	}
}

func (m *Model) renderIdentities(width, height int) string {
	leftWidth := max(min(width*4/10, 48), 28)
	// Account for 2 border columns on each panel plus 1 space separator.
	rightWidth := max(width-leftWidth-5, 34)
	paneHeight := max(height, 10)

	leftContent := m.renderIdentitiesList(leftWidth-4, paneHeight-2)
	rightContent := m.renderIdentityDetails(rightWidth-4, paneHeight-2)

	leftPanel := m.styles.panelFocused.Width(leftWidth).Height(paneHeight).Render(leftContent)
	rightPanel := m.styles.panel.Width(rightWidth).Height(paneHeight).Render(rightContent)
	return lipgloss.JoinHorizontal(lipgloss.Top, leftPanel, " ", rightPanel)
}

func (m *Model) renderIdentitiesList(innerWidth, innerHeight int) string {
	lines := []string{
		m.styles.panelTitle.Render(fmt.Sprintf("Identities (%d)", len(m.identities.items))),
	}
	if len(m.identities.items) == 0 {
		lines = append(lines, "", m.styles.muted.Render("No identities found. Press n to create one."))
		return strings.Join(lines, "\n")
	}

	maxRows := max(innerHeight-2, 4)
	cursor := clampIndex(m.identities.cursor, len(m.identities.items))
	start, end := visibleWindow(cursor, len(m.identities.items), maxRows)

	for index := start; index < end; index++ {
		identity := m.identities.items[index]
		badges := make([]string, 0, 4)
		badges = append(badges, identity.AuthType)
		scope := identity.NetworkScope
		if scope == "" {
			scope = client.NetworkScopePrivateOnly
		}
		badges = append(badges, scope)
		if identity.IsAdmin {
			badges = append(badges, "ADMIN")
		}
		if identity.Disabled {
			badges = append(badges, "DISABLED")
		}
		rowText := fmt.Sprintf("%s  [%s]", identity.Name, strings.Join(badges, " | "))
		trimmed := truncateText(rowText, max(innerWidth, 16))
		if index == cursor {
			lines = append(lines, m.styles.rowSelected.Width(max(innerWidth, 16)).Render(trimmed))
		} else {
			lines = append(lines, m.styles.rowNormal.Render(trimmed))
		}
	}
	return strings.Join(lines, "\n")
}

func (m *Model) renderIdentityDetails(innerWidth, _ int) string {
	selected, ok := m.identities.selected()
	if !ok {
		return m.styles.muted.Render("Select an identity to inspect its configuration and policies.")
	}

	var lines []string
	titleParts := []string{m.styles.panelTitle.Render(selected.Name)}
	if selected.IsAdmin {
		titleParts = append(titleParts, m.styles.adminBadge.Render("ADMIN"))
	}
	if selected.Disabled {
		titleParts = append(titleParts, m.styles.disabledBadge.Render("DISABLED"))
	}
	lines = append(lines, strings.Join(titleParts, " "))
	if selected.Description != "" {
		lines = append(lines, m.styles.muted.Render(truncateText(selected.Description, max(innerWidth, 20))))
	}
	lines = append(lines, "")

	scope := selected.NetworkScope
	if scope == "" {
		scope = client.NetworkScopePrivateOnly
	}
	scopeStyled := m.styles.scopePrivate.Render(scope)
	if scope == client.NetworkScopeAny {
		scopeStyled = m.styles.scopeAny.Render(scope)
	}

	allowedCIDRs := "any"
	if len(selected.AllowedCIDRs) > 0 {
		allowedCIDRs = strings.Join(selected.AllowedCIDRs, ", ")
	}
	ttlSummary := fmt.Sprintf("token=%ds / max=%ds", selected.TokenTTLSeconds, selected.MaxTTLSeconds)

	lines = append(lines,
		fmt.Sprintf("%s %s", m.styles.fieldLabel.Render("ID:           "), selected.ID),
		fmt.Sprintf("%s %s", m.styles.fieldLabel.Render("Auth Type:    "), m.styles.infoBadge.Render(selected.AuthType)),
		fmt.Sprintf("%s %s", m.styles.fieldLabel.Render("Network Scope:"), scopeStyled),
		fmt.Sprintf("%s %s", m.styles.fieldLabel.Render("Allowed CIDRs:"), truncateText(allowedCIDRs, max(innerWidth-16, 12))),
		fmt.Sprintf("%s %s", m.styles.fieldLabel.Render("Token TTLs:   "), ttlSummary),
	)
	if selected.RevokedBefore != nil && !selected.RevokedBefore.IsZero() {
		lines = append(lines, fmt.Sprintf("%s %s", m.styles.fieldLabel.Render("Revoked Prior:"), formatTimestampShort(*selected.RevokedBefore)))
	}

	lines = append(lines, "", m.styles.panelTitle.Render(fmt.Sprintf("Policies (%d)", len(selected.Policies))))
	if len(selected.Policies) == 0 {
		if selected.IsAdmin {
			lines = append(lines, m.styles.muted.Render("  (full admin access)"))
		} else {
			lines = append(lines, m.styles.muted.Render("  (default deny: no policies attached)"))
		}
	} else {
		for _, rule := range selected.Policies {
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

	if selected.AuthType == client.AuthTypeOIDC || selected.OIDC != nil {
		lines = append(lines, "", m.styles.panelTitle.Render("OIDC Trust Config"))
		if selected.OIDC == nil {
			lines = append(lines, m.styles.muted.Render("  (no OIDC trust configured)"))
		} else {
			if selected.OIDC.Provider != "" {
				lines = append(lines, fmt.Sprintf("  Provider: %s", selected.OIDC.Provider))
			}
			lines = append(lines,
				fmt.Sprintf("  Issuer:   %s", truncateText(selected.OIDC.Issuer, max(innerWidth-12, 12))),
				fmt.Sprintf("  Audience: %s", truncateText(selected.OIDC.Audience, max(innerWidth-12, 12))),
			)
			if selected.OIDC.Subject != "" {
				lines = append(lines, fmt.Sprintf("  Subject:  %s", truncateText(selected.OIDC.Subject, max(innerWidth-12, 12))))
			}
			for _, claimKey := range slices.Sorted(maps.Keys(selected.OIDC.Claims)) {
				values := strings.Join(selected.OIDC.Claims[claimKey], ", ")
				lines = append(lines, fmt.Sprintf("  Claim %-12s %s", claimKey+":", truncateText(values, max(innerWidth-22, 10))))
			}
		}
	} else {
		lines = append(lines, "", m.styles.panelTitle.Render(fmt.Sprintf("Client Secrets (%d)", len(selected.ClientSecrets))))
		if len(selected.ClientSecrets) == 0 {
			lines = append(lines, m.styles.muted.Render("  No active client secrets. Press s to mint one."))
		} else {
			for _, secretRecord := range selected.ClientSecrets {
				stateLabel := m.styles.okBadge.Render("active")
				if secretRecord.RevokedAt != nil {
					stateLabel = m.styles.errorBadge.Render("revoked")
				}
				description := secretRecord.Description
				if description == "" {
					description = "-"
				}
				lines = append(lines, fmt.Sprintf("  %s  (%s)  %s  %s",
					secretRecord.Prefix,
					stateLabel,
					formatTimestampShort(secretRecord.CreatedAt),
					truncateText(description, max(innerWidth-38, 10)),
				))
			}
		}
	}

	return strings.Join(lines, "\n")
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	client "github.com/cafecito-games/boveda/sdk/go"
)

const defaultAuditLimit = 200

var auditOutcomeFilters = []string{"all", "allowed", "denied"}

type auditState struct {
	events       []client.AuditEvent
	cursor       int
	outcomeIndex int

	filterActive bool
	filterInput  textField
}

func newAuditState() auditState {
	filter := newTextField("filter by actor, project, or action (or actor:x project:y action:z)...", "", 128)
	filter.prompt = "/ "

	return auditState{
		filterInput: filter,
	}
}

func (state *auditState) outcomeFilter() string {
	return auditOutcomeFilters[state.outcomeIndex%len(auditOutcomeFilters)]
}

func (state *auditState) buildAPIQuery() client.AuditFilter {
	filter := client.AuditFilter{
		Limit: defaultAuditLimit,
	}
	if outcome := state.outcomeFilter(); outcome != "all" {
		filter.Outcome = outcome
	}
	for token := range strings.FieldsSeq(state.filterInput.Value()) {
		key, value, hasPrefix := strings.Cut(token, ":")
		if !hasPrefix || value == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "actor":
			filter.Actor = value
		case "project":
			filter.Project = value
		case "action":
			filter.Action = value
		}
	}
	return filter
}

func (state *auditState) filteredEvents() []client.AuditEvent {
	outcome := state.outcomeFilter()
	query := strings.TrimSpace(state.filterInput.Value())

	var freeTerms []string
	var actorTerm, projectTerm, actionTerm string
	for token := range strings.FieldsSeq(query) {
		if key, value, hasPrefix := strings.Cut(token, ":"); hasPrefix && value != "" {
			switch strings.ToLower(key) {
			case "actor":
				actorTerm = strings.ToLower(value)
				continue
			case "project":
				projectTerm = strings.ToLower(value)
				continue
			case "action":
				actionTerm = strings.ToLower(value)
				continue
			}
		}
		freeTerms = append(freeTerms, strings.ToLower(token))
	}

	matched := make([]client.AuditEvent, 0, len(state.events))
	for _, event := range state.events {
		if outcome != "all" && !strings.EqualFold(event.Outcome, outcome) {
			continue
		}
		if actorTerm != "" &&
			!strings.Contains(strings.ToLower(event.ActorName), actorTerm) &&
			!strings.Contains(strings.ToLower(event.ActorID), actorTerm) {
			continue
		}
		if projectTerm != "" && !strings.Contains(strings.ToLower(event.Project), projectTerm) {
			continue
		}
		if actionTerm != "" && !strings.Contains(strings.ToLower(event.Action), actionTerm) {
			continue
		}
		if len(freeTerms) > 0 {
			haystack := strings.ToLower(strings.Join([]string{
				event.ActorName,
				event.ActorID,
				event.Project,
				event.Environment,
				event.Path,
				event.SecretName,
				event.Action,
				event.Listener,
				event.Detail,
				event.ErrorCode,
			}, " "))
			allFound := true
			for _, term := range freeTerms {
				if !strings.Contains(haystack, term) {
					allFound = false
					break
				}
			}
			if !allFound {
				continue
			}
		}
		matched = append(matched, event)
	}
	return matched
}

func (m *Model) loadAuditCmd() tea.Cmd {
	source := m.dataSource
	filter := m.audit.buildAPIQuery()
	return func() tea.Msg {
		if source == nil {
			return auditLoadedMsg{}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		response, err := source.QueryAudit(ctx, filter)
		return auditLoadedMsg{events: response.Events, err: err}
	}
}

func (m *Model) handleAuditLoaded(message auditLoadedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		return m, nil
	}
	m.audit.events = slices.Clone(message.events)
	m.audit.cursor = clampIndex(m.audit.cursor, len(m.audit.filteredEvents()))
	return m, nil
}

func (m *Model) handleAuditFilterKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch keyMessage.Type {
	case tea.KeyEsc:
		m.audit.filterActive = false
		m.audit.filterInput.Blur()
		m.audit.filterInput.SetValue("")
		m.audit.cursor = 0
		return m, m.loadAuditCmd()
	case tea.KeyEnter:
		m.audit.filterActive = false
		m.audit.filterInput.Blur()
		m.audit.cursor = 0
		return m, m.loadAuditCmd()
	}
	m.audit.filterInput.Update(keyMessage)
	m.audit.cursor = clampIndex(m.audit.cursor, len(m.audit.filteredEvents()))
	return m, nil
}

func (m *Model) handleAuditKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch keyMessage.String() {
	case "j", "down":
		filtered := m.audit.filteredEvents()
		if len(filtered) > 0 {
			m.audit.cursor = clampIndex(m.audit.cursor+1, len(filtered))
		}
		return m, nil
	case "k", "up":
		filtered := m.audit.filteredEvents()
		if len(filtered) > 0 {
			m.audit.cursor = clampIndex(m.audit.cursor-1, len(filtered))
		}
		return m, nil
	case "f":
		m.audit.outcomeIndex = (m.audit.outcomeIndex + 1) % len(auditOutcomeFilters)
		m.audit.cursor = 0
		m.statusMessage = "Audit outcome filter: " + m.audit.outcomeFilter()
		m.loading = true
		return m, m.loadAuditCmd()
	case "/":
		m.audit.filterActive = true
		m.audit.filterInput.Focus()
		return m, nil
	case "esc":
		if m.audit.filterInput.Value() != "" || m.audit.outcomeIndex != 0 {
			m.audit.filterInput.SetValue("")
			m.audit.outcomeIndex = 0
			m.audit.cursor = 0
			m.statusMessage = "Cleared audit filters"
			m.loading = true
			return m, m.loadAuditCmd()
		}
		return m, nil
	}
	return m, nil
}

func formatAuditTarget(event client.AuditEvent) string {
	if event.Project == "" && event.Path == "" && event.SecretName == "" {
		return "-"
	}
	var builder strings.Builder
	if event.Project != "" {
		builder.WriteString(event.Project)
		if event.Environment != "" {
			builder.WriteString("/")
			builder.WriteString(event.Environment)
		}
	}
	if event.Path != "" {
		if builder.Len() > 0 {
			builder.WriteString(":")
		}
		builder.WriteString(event.Path)
	}
	if event.SecretName != "" {
		if !strings.HasSuffix(builder.String(), "/") {
			builder.WriteString("/")
		}
		builder.WriteString(event.SecretName)
	}
	return builder.String()
}

func (m *Model) renderAudit(width, height int) string {
	innerWidth := max(width-4, 40)
	filtered := m.audit.filteredEvents()

	outcomeBadge := m.styles.pillInactive.Render("outcome: " + m.audit.outcomeFilter())
	if m.audit.outcomeFilter() == "allowed" {
		outcomeBadge = m.styles.okBadge.Render("[outcome: allowed]")
	} else if m.audit.outcomeFilter() == "denied" {
		outcomeBadge = m.styles.errorBadge.Render("[outcome: denied]")
	}

	header := fmt.Sprintf("%s  %s",
		m.styles.panelTitle.Render(fmt.Sprintf("Audit Log (%d events)", len(filtered))),
		outcomeBadge,
	)

	lines := []string{header}
	if m.audit.filterActive {
		lines = append(lines, m.styles.searchBar.Width(max(innerWidth-2, 20)).Render(m.audit.filterInput.View()))
	} else if query := strings.TrimSpace(m.audit.filterInput.Value()); query != "" {
		lines = append(lines, m.styles.accent.Render("Filter: "+query)+"  "+m.styles.muted.Render("(esc to clear)"))
	}

	timestampWidth := 16
	outcomeWidth := 8
	actionWidth := 16
	actorWidth := 15
	listenerWidth := 9
	targetWidth := max(min(innerWidth/5, 24), 12)
	detailWidth := max(innerWidth-timestampWidth-outcomeWidth-actionWidth-actorWidth-listenerWidth-targetWidth-7, 10)

	columnHeader := fmt.Sprintf("%-*s %-*s %-*s %-*s %-*s %-*s %s",
		timestampWidth, "Timestamp",
		outcomeWidth, "Outcome",
		actionWidth, "Action",
		actorWidth, "Actor",
		listenerWidth, "Listener",
		targetWidth, "Target",
		"Detail",
	)
	lines = append(lines, m.styles.tableHeader.Render(truncateText(columnHeader, innerWidth)))

	if len(filtered) == 0 {
		lines = append(lines, "", m.styles.muted.Render("No audit events match the active filters."))
	} else {
		maxRows := max(height-8, 4)
		cursor := clampIndex(m.audit.cursor, len(filtered))
		start, end := visibleWindow(cursor, len(filtered), maxRows)

		for index := start; index < end; index++ {
			event := filtered[index]
			actor := event.ActorName
			if actor == "" {
				actor = event.ActorID
			}
			if actor == "" {
				actor = "anonymous"
			}
			detail := event.Detail
			if detail == "" {
				detail = event.ErrorCode
			}
			if detail == "" {
				detail = "-"
			}
			target := formatAuditTarget(event)

			row := fmt.Sprintf("%-*s %-*s %-*s %-*s %-*s %-*s %s",
				timestampWidth, formatTimestampShort(event.Timestamp),
				outcomeWidth, truncateText(event.Outcome, outcomeWidth),
				actionWidth, truncateText(event.Action, actionWidth),
				actorWidth, truncateText(actor, actorWidth),
				listenerWidth, truncateText(event.Listener, listenerWidth),
				targetWidth, truncateText(target, targetWidth),
				truncateText(detail, detailWidth),
			)
			trimmed := truncateText(row, innerWidth)
			if index == cursor {
				lines = append(lines, m.styles.rowSelected.Width(innerWidth).Render(trimmed))
			} else if strings.EqualFold(event.Outcome, "denied") {
				lines = append(lines, m.styles.errorBadge.Render(trimmed))
			} else {
				outcomeCol := fmt.Sprintf("%-*s", outcomeWidth, truncateText(event.Outcome, outcomeWidth))
				styledRow := fmt.Sprintf("%-*s %s %-*s %-*s %-*s %-*s %s",
					timestampWidth, formatTimestampShort(event.Timestamp),
					m.styles.okBadge.Render(outcomeCol),
					actionWidth, truncateText(event.Action, actionWidth),
					actorWidth, truncateText(actor, actorWidth),
					listenerWidth, truncateText(event.Listener, listenerWidth),
					targetWidth, truncateText(target, targetWidth),
					truncateText(detail, detailWidth),
				)
				lines = append(lines, styledRow)
			}
		}

		selected := filtered[cursor]
		summary := fmt.Sprintf("Selected: id=%s  req=%s  ip=%s  auth=%s  detail=%s",
			selected.ID,
			fallbackDash(selected.RequestID),
			fallbackDash(selected.SourceIP),
			fallbackDash(selected.AuthMethod),
			fallbackDash(selected.Detail),
		)
		lines = append(lines, "", m.styles.muted.Render(truncateText(summary, innerWidth)))
	}

	return m.styles.panelFocused.Width(max(width-2, 40)).Height(max(height, 10)).Render(strings.Join(lines, "\n"))
}

func fallbackDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package tui

import "github.com/charmbracelet/lipgloss"

type theme struct {
	headerBar        lipgloss.Style
	brand            lipgloss.Style
	urlPill          lipgloss.Style
	callerPill       lipgloss.Style
	tabActive        lipgloss.Style
	tabInactive      lipgloss.Style
	panel            lipgloss.Style
	panelFocused     lipgloss.Style
	panelTitle       lipgloss.Style
	tableHeader      lipgloss.Style
	rowSelected      lipgloss.Style
	rowNormal        lipgloss.Style
	muted            lipgloss.Style
	accent           lipgloss.Style
	maskedValue      lipgloss.Style
	revealedValue    lipgloss.Style
	okBadge          lipgloss.Style
	warnBadge        lipgloss.Style
	errorBadge       lipgloss.Style
	infoBadge        lipgloss.Style
	adminBadge       lipgloss.Style
	disabledBadge    lipgloss.Style
	scopePrivate     lipgloss.Style
	scopeAny         lipgloss.Style
	searchBar        lipgloss.Style
	toastOK          lipgloss.Style
	toastError       lipgloss.Style
	footer           lipgloss.Style
	modal            lipgloss.Style
	modalDanger      lipgloss.Style
	modalTitle       lipgloss.Style
	fieldLabel       lipgloss.Style
	fieldLabelActive lipgloss.Style
	codeBox          lipgloss.Style
	helpModal        lipgloss.Style
	kpiCard          lipgloss.Style
	kpiLabel         lipgloss.Style
	kpiValue         lipgloss.Style
	pillActive       lipgloss.Style
	pillInactive     lipgloss.Style
}

func defaultTheme() theme {
	return theme{
		headerBar: lipgloss.NewStyle().
			Background(lipgloss.Color("#0F172A")).
			Foreground(lipgloss.Color("#F8FAFC")).
			Padding(0, 1),
		brand: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#38BDF8")),
		urlPill: lipgloss.NewStyle().
			Background(lipgloss.Color("#1E293B")).
			Foreground(lipgloss.Color("#CBD5E1")).
			Padding(0, 1),
		callerPill: lipgloss.NewStyle().
			Background(lipgloss.Color("#065F46")).
			Foreground(lipgloss.Color("#A7F3D0")).
			Bold(true).
			Padding(0, 1),
		tabActive: lipgloss.NewStyle().
			Background(lipgloss.Color("#0284C7")).
			Foreground(lipgloss.Color("#F8FAFC")).
			Bold(true).
			Padding(0, 1),
		tabInactive: lipgloss.NewStyle().
			Background(lipgloss.Color("#1E293B")).
			Foreground(lipgloss.Color("#94A3B8")).
			Padding(0, 1),
		panel: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#334155")).
			Padding(0, 1),
		panelFocused: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#38BDF8")).
			Padding(0, 1),
		panelTitle: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#E2E8F0")),
		tableHeader: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#94A3B8")),
		rowSelected: lipgloss.NewStyle().
			Background(lipgloss.Color("#1E3A5F")).
			Foreground(lipgloss.Color("#F8FAFC")).
			Bold(true),
		rowNormal: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#CBD5E1")),
		muted: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#64748B")),
		accent: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#38BDF8")).
			Bold(true),
		maskedValue: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#64748B")),
		revealedValue: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FDE68A")).
			Bold(true),
		okBadge: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#34D399")).
			Bold(true),
		warnBadge: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#F59E0B")).
			Bold(true),
		errorBadge: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#F43F5E")).
			Bold(true),
		infoBadge: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#38BDF8")).
			Bold(true),
		adminBadge: lipgloss.NewStyle().
			Background(lipgloss.Color("#7C3AED")).
			Foreground(lipgloss.Color("#F5F3FF")).
			Bold(true).
			Padding(0, 1),
		disabledBadge: lipgloss.NewStyle().
			Background(lipgloss.Color("#9F1239")).
			Foreground(lipgloss.Color("#FFE4E6")).
			Bold(true).
			Padding(0, 1),
		scopePrivate: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#34D399")),
		scopeAny: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#F59E0B")),
		searchBar: lipgloss.NewStyle().
			Border(lipgloss.NormalBorder()).
			BorderForeground(lipgloss.Color("#38BDF8")).
			Padding(0, 1),
		toastOK: lipgloss.NewStyle().
			Background(lipgloss.Color("#064E3B")).
			Foreground(lipgloss.Color("#A7F3D0")).
			Padding(0, 1),
		toastError: lipgloss.NewStyle().
			Background(lipgloss.Color("#881337")).
			Foreground(lipgloss.Color("#FFE4E6")).
			Bold(true).
			Padding(0, 1),
		footer: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#94A3B8")),
		modal: lipgloss.NewStyle().
			Border(lipgloss.DoubleBorder()).
			BorderForeground(lipgloss.Color("#38BDF8")).
			Background(lipgloss.Color("#0F172A")).
			Foreground(lipgloss.Color("#E2E8F0")).
			Padding(1, 2),
		modalDanger: lipgloss.NewStyle().
			Border(lipgloss.DoubleBorder()).
			BorderForeground(lipgloss.Color("#F43F5E")).
			Background(lipgloss.Color("#0F172A")).
			Foreground(lipgloss.Color("#E2E8F0")).
			Padding(1, 2),
		modalTitle: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#38BDF8")),
		fieldLabel: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#94A3B8")),
		fieldLabelActive: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#38BDF8")).
			Bold(true),
		codeBox: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#334155")).
			Foreground(lipgloss.Color("#E2E8F0")).
			Padding(0, 1),
		helpModal: lipgloss.NewStyle().
			Border(lipgloss.DoubleBorder()).
			BorderForeground(lipgloss.Color("#38BDF8")).
			Background(lipgloss.Color("#0F172A")).
			Foreground(lipgloss.Color("#E2E8F0")).
			Padding(1, 2),
		kpiCard: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#334155")).
			Padding(0, 1),
		kpiLabel: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#94A3B8")),
		kpiValue: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#F8FAFC")),
		pillActive: lipgloss.NewStyle().
			Background(lipgloss.Color("#0284C7")).
			Foreground(lipgloss.Color("#F8FAFC")).
			Bold(true).
			Padding(0, 1),
		pillInactive: lipgloss.NewStyle().
			Background(lipgloss.Color("#1E293B")).
			Foreground(lipgloss.Color("#94A3B8")).
			Padding(0, 1),
	}
}

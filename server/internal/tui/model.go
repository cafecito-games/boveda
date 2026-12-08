// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package tui

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/model"
)

const (
	defaultWidth   = 120
	defaultHeight  = 36
	requestTimeout = 15 * time.Second
	maskedDisplay  = "••••••••"
)

// Tab identifies one of the four top-level views in the Boveda TUI.
type Tab int

const (
	TabExplorer Tab = iota
	TabIdentities
	TabAudit
	TabStatus
)

var tabLabels = []string{
	"[1] Explorer",
	"[2] Identities",
	"[3] Audit",
	"[4] Status",
}

const totalTabCount = 4

// Model is the Bubble Tea state machine for the interactive Boveda TUI.
type Model struct {
	dataSource DataSource
	publicURL  string
	styles     theme

	width     int
	height    int
	activeTab Tab

	loading       bool
	statusMessage string
	lastError     string
	showHelp      bool

	explorer   explorerState
	identities identitiesState
	audit      auditState
	status     statusState
	modal      modalState

	clipboardWriter func(string) error
}

// Run launches the interactive Bubble Tea TUI until the user quits or ctx is canceled.
func Run(ctx context.Context, dataSource DataSource, publicURL string) error {
	tuiModel := NewModel(dataSource, publicURL)
	program := tea.NewProgram(
		tuiModel,
		tea.WithContext(ctx),
		tea.WithAltScreen(),
	)
	_, err := program.Run()
	return err
}

// NewModel initializes a Boveda TUI Model for interactive execution or headless testing.
func NewModel(dataSource DataSource, publicURL string) *Model {
	return &Model{
		dataSource:      dataSource,
		publicURL:       strings.TrimRight(strings.TrimSpace(publicURL), "/"),
		styles:          defaultTheme(),
		width:           defaultWidth,
		height:          defaultHeight,
		activeTab:       TabExplorer,
		explorer:        newExplorerState(),
		identities:      newIdentitiesState(),
		audit:           newAuditState(),
		status:          statusState{},
		modal:           modalState{},
		clipboardWriter: writeSystemClipboard,
	}
}

// ActiveTab returns the currently displayed top-level tab.
func (m *Model) ActiveTab() Tab {
	return m.activeTab
}

// StatusMessage returns the most recent informational toast message.
func (m *Model) StatusMessage() string {
	return m.statusMessage
}

// LastError returns the most recent error banner text.
func (m *Model) LastError() string {
	return m.lastError
}

// Init kicks off initial vault metadata, identity context, and explorer data loading.
func (m *Model) Init() tea.Cmd {
	m.loading = true
	return tea.Batch(
		m.loadProjectsCmd(),
		m.loadWhoAmICmd(),
		m.loadStatusCmd(),
	)
}

// Update processes terminal events, keyboard input, and asynchronous API responses.
func (m *Model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch typed := message.(type) {
	case tea.WindowSizeMsg:
		if typed.Width > 0 {
			m.width = typed.Width
		}
		if typed.Height > 0 {
			m.height = typed.Height
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(typed)

	case projectsLoadedMsg:
		return m.handleProjectsLoaded(typed)

	case foldersLoadedMsg:
		return m.handleFoldersLoaded(typed)

	case secretsLoadedMsg:
		return m.handleSecretsLoaded(typed)

	case secretFetchedMsg:
		return m.handleSecretFetched(typed)

	case secretSavedMsg:
		return m.handleSecretSaved(typed)

	case secretDeletedMsg:
		return m.handleSecretDeleted(typed)

	case folderCreatedMsg:
		return m.handleFolderCreated(typed)

	case projectCreatedMsg:
		return m.handleProjectCreated(typed)

	case secretVersionsLoadedMsg:
		return m.handleSecretVersionsLoaded(typed)

	case secretRolledBackMsg:
		return m.handleSecretRolledBack(typed)

	case identitiesLoadedMsg:
		return m.handleIdentitiesLoaded(typed)

	case identityCreatedMsg:
		return m.handleIdentityCreated(typed)

	case identityDeletedMsg:
		return m.handleIdentityDeleted(typed)

	case clientSecretCreatedMsg:
		return m.handleClientSecretCreated(typed)

	case identityTokensRevokedMsg:
		return m.handleIdentityTokensRevoked(typed)

	case auditLoadedMsg:
		return m.handleAuditLoaded(typed)

	case statusLoadedMsg:
		return m.handleStatusLoaded(typed)

	case whoAmILoadedMsg:
		return m.handleWhoAmILoaded(typed)

	case clipboardCopiedMsg:
		if typed.err != nil {
			m.lastError = typed.err.Error()
			return m, nil
		}
		m.lastError = ""
		m.statusMessage = typed.label
		return m, nil
	}

	return m, nil
}

func (m *Model) handleKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := keyMessage.String()

	if key == "ctrl+c" {
		return m, tea.Quit
	}

	if m.showHelp {
		switch key {
		case "esc", "?", "q":
			m.showHelp = false
		}
		return m, nil
	}

	if m.modal.kind != modalNone {
		return m.handleModalKey(keyMessage)
	}

	if m.activeTab == TabExplorer && m.explorer.filterActive {
		return m.handleExplorerFilterKey(keyMessage)
	}
	if m.activeTab == TabAudit && m.audit.filterActive {
		return m.handleAuditFilterKey(keyMessage)
	}

	switch key {
	case "q":
		return m, tea.Quit
	case "?":
		m.showHelp = true
		return m, nil
	case "1":
		return m.switchTab(TabExplorer)
	case "2":
		return m.switchTab(TabIdentities)
	case "3":
		return m.switchTab(TabAudit)
	case "4":
		return m.switchTab(TabStatus)
	case "tab":
		next := Tab((int(m.activeTab) + 1) % totalTabCount)
		return m.switchTab(next)
	case "shift+tab":
		previous := Tab((int(m.activeTab) - 1 + totalTabCount) % totalTabCount)
		return m.switchTab(previous)
	case "R":
		return m.refreshActiveTab()
	}

	switch m.activeTab {
	case TabExplorer:
		return m.handleExplorerKey(keyMessage)
	case TabIdentities:
		return m.handleIdentitiesKey(keyMessage)
	case TabAudit:
		return m.handleAuditKey(keyMessage)
	case TabStatus:
		return m.handleStatusKey(keyMessage)
	}

	return m, nil
}

func (m *Model) switchTab(next Tab) (tea.Model, tea.Cmd) {
	if m.activeTab == next {
		return m, nil
	}
	m.activeTab = next
	m.lastError = ""
	m.statusMessage = ""
	return m, m.loadActiveTabCmd()
}

func (m *Model) refreshActiveTab() (tea.Model, tea.Cmd) {
	m.loading = true
	m.lastError = ""
	m.statusMessage = "Refreshing..."
	if m.activeTab == TabExplorer {
		clear(m.explorer.revealed)
	}
	return m, m.loadActiveTabCmd()
}

func (m *Model) loadActiveTabCmd() tea.Cmd {
	m.loading = true
	switch m.activeTab {
	case TabExplorer:
		commands := []tea.Cmd{m.loadProjectsCmd()}
		if m.explorer.activeProject != "" && m.explorer.activeEnvironment != "" {
			commands = append(
				commands,
				m.loadFoldersCmd(m.explorer.activeProject, m.explorer.activeEnvironment),
				m.loadSecretsCmd(m.explorer.activeProject, m.explorer.activeEnvironment, m.explorer.activeFolder),
			)
		}
		return tea.Batch(commands...)
	case TabIdentities:
		return m.loadIdentitiesCmd()
	case TabAudit:
		return m.loadAuditCmd()
	case TabStatus:
		return tea.Batch(m.loadStatusCmd(), m.loadWhoAmICmd())
	default:
		m.loading = false
		return nil
	}
}

func (m *Model) finishLoading(err error) bool {
	m.loading = false
	if m.statusMessage == "Refreshing..." {
		m.statusMessage = ""
	}
	if err != nil {
		m.lastError = err.Error()
		return false
	}
	m.lastError = ""
	return true
}

func (m *Model) effectivePublicURL() string {
	if m.status.hasVaultStatus && strings.TrimSpace(m.status.vaultStatus.PublicURL) != "" {
		return strings.TrimRight(strings.TrimSpace(m.status.vaultStatus.PublicURL), "/")
	}
	if m.publicURL != "" {
		return m.publicURL
	}
	return "https://boveda.example.com"
}

// View renders the active Boveda TUI screen, modals, or help overlay.
func (m *Model) View() string {
	width := max(m.width, 48)
	height := max(m.height, 18)

	sections := []string{
		m.renderHeader(width),
		m.renderTabBar(width),
	}

	if toast := m.renderToastBar(width); toast != "" {
		sections = append(sections, toast)
	}

	bodyWidth := max(width-2, 44)
	bodyHeight := max(height-7, 10)

	switch {
	case m.showHelp:
		sections = append(sections, m.renderHelpOverlay(bodyWidth))
	case m.modal.kind != modalNone:
		sections = append(sections, m.renderModal(bodyWidth))
	default:
		switch m.activeTab {
		case TabExplorer:
			sections = append(sections, m.renderExplorer(bodyWidth, bodyHeight))
		case TabIdentities:
			sections = append(sections, m.renderIdentities(bodyWidth, bodyHeight))
		case TabAudit:
			sections = append(sections, m.renderAudit(bodyWidth, bodyHeight))
		case TabStatus:
			sections = append(sections, m.renderStatus(bodyWidth, bodyHeight))
		}
	}

	sections = append(sections, m.renderFooter(width))
	return strings.Join(sections, "\n")
}

func (m *Model) renderHeader(width int) string {
	brand := m.styles.brand.Render("BOVEDA")

	urlLabel := m.publicURL
	if urlLabel == "" && m.status.hasVaultStatus {
		urlLabel = m.status.vaultStatus.PublicURL
	}
	if urlLabel == "" {
		urlLabel = "local"
	}
	urlPill := m.styles.urlPill.Render(truncateText(urlLabel, max(width/3, 18)))

	callerLabel := "unauthenticated"
	if m.status.hasWhoAmI {
		callerLabel = m.status.whoAmI.IdentityName
		if callerLabel == "" {
			callerLabel = m.status.whoAmI.IdentityID
		}
		if m.status.whoAmI.IsAdmin {
			callerLabel += " [admin]"
		}
	}
	callerPill := m.styles.callerPill.Render(truncateText(callerLabel, max(width/3, 16)))

	left := brand + "  " + urlPill
	right := callerPill
	gap := max(width-lipgloss.Width(left)-lipgloss.Width(right)-2, 1)
	return m.styles.headerBar.Width(width).Render(left + strings.Repeat(" ", gap) + right)
}

func (m *Model) renderTabBar(width int) string {
	pills := make([]string, len(tabLabels))
	for index, label := range tabLabels {
		if Tab(index) == m.activeTab {
			pills[index] = m.styles.tabActive.Render(label)
		} else {
			pills[index] = m.styles.tabInactive.Render(label)
		}
	}
	bar := strings.Join(pills, "  ")
	if m.loading {
		bar += "  " + m.styles.accent.Render("loading...")
	}
	return lipgloss.NewStyle().MaxWidth(width).Render(bar)
}

func (m *Model) renderToastBar(width int) string {
	maxContent := max(width-4, 20)
	if m.lastError != "" {
		return m.styles.toastError.Render("Error: " + truncateText(m.lastError, maxContent))
	}
	if m.statusMessage != "" {
		return m.styles.toastOK.Render(truncateText(m.statusMessage, maxContent))
	}
	return ""
}

func (m *Model) renderFooter(width int) string {
	var hint string
	if m.modal.kind != modalNone {
		hint = m.modalFooterHint()
	} else {
		switch m.activeTab {
		case TabExplorer:
			hint = "h/l pane  j/k nav  / filter  r reveal  c copy  n new  e edit  f folder  P project  v versions  d del  R refresh  ? help  q quit"
		case TabIdentities:
			hint = "j/k nav  n create (Universal/OIDC)  s mint secret  g snippet  x revoke tokens  d del  R refresh  ? help  q quit"
		case TabAudit:
			hint = "j/k nav  f cycle outcome  / filter  esc clear  R refresh  1-4/tab views  ? help  q quit"
		case TabStatus:
			hint = "R refresh  1-4 / tab switch views  ? help  q quit"
		}
	}
	return m.styles.footer.Render(truncateText(hint, max(width-2, 20)))
}

func (m *Model) renderHelpOverlay(width int) string {
	lines := []string{
		m.styles.panelTitle.Render("Boveda TUI Keybindings"),
		"",
		"  Global Navigation",
		"    1 - 4 / tab / shift+tab   Switch views (Explorer, Identities, Audit, Status)",
		"    R                         Refresh active view",
		"    ?                         Toggle this help overlay",
		"    q / ctrl+c                Quit",
		"",
		"  Explorer View [1]",
		"    h / l / ← →               Switch focus between Tree and Secrets panes",
		"    j / k / ↑ ↓               Move selection",
		"    enter                     Expand/collapse tree node or jump to secrets",
		"    /                         Instant fuzzy filter secrets (esc clears)",
		"    r                         Reveal or hide selected secret value (lazy fetch)",
		"    c                         Copy selected secret value to clipboard",
		"    n / e / d                 Create, edit, or delete secret",
		"    v                         Open secret version history & rollback (enter/b)",
		"    f / P                     Create folder or create project",
		"",
		"  Identities View [2]",
		"    n                         Create identity (Universal Auth or GitHub OIDC wizard)",
		"    s                         Mint one-time Universal Auth client secret",
		"    g                         Generate & copy auth snippet (tab cycles format)",
		"    x / d                     Revoke active tokens or delete identity",
		"",
		"  Audit View [3]",
		"    f                         Cycle outcome filter (all / allowed / denied)",
		"    /                         Filter by actor, project, or action (esc clears)",
		"",
		m.styles.muted.Render("Press esc, ?, or q to close help."),
	}
	return m.styles.helpModal.Width(min(max(width-4, 44), 90)).Render(strings.Join(lines, "\n"))
}

// Async Bubble Tea message types.

type projectsLoadedMsg struct {
	projects []client.Project
	err      error
}

type foldersLoadedMsg struct {
	project     string
	environment string
	folders     []client.FolderInfo
	err         error
}

type secretsLoadedMsg struct {
	project     string
	environment string
	folderPath  string
	secrets     []client.SecretItem
	err         error
}

type secretFetchAction int

const (
	secretActionReveal secretFetchAction = iota
	secretActionCopy
	secretActionEdit
)

type secretFetchedMsg struct {
	project     string
	environment string
	folderPath  string
	name        string
	action      secretFetchAction
	item        client.SecretItem
	err         error
}

type secretSavedMsg struct {
	item      client.SecretItem
	isUpdated bool
	err       error
}

type secretDeletedMsg struct {
	project     string
	environment string
	folderPath  string
	name        string
	err         error
}

type folderCreatedMsg struct {
	project     string
	environment string
	folder      client.FolderInfo
	err         error
}

type projectCreatedMsg struct {
	project client.Project
	err     error
}

type secretVersionsLoadedMsg struct {
	response client.ListSecretVersionsResponse
	err      error
}

type secretRolledBackMsg struct {
	item          client.SecretItem
	targetVersion int
	err           error
}

type identitiesLoadedMsg struct {
	identities []client.Identity
	err        error
}

type identityCreatedMsg struct {
	identity client.Identity
	err      error
}

type identityDeletedMsg struct {
	identityID string
	name       string
	err        error
}

type clientSecretCreatedMsg struct {
	identityName string
	response     client.CreateClientSecretResponse
	err          error
}

type identityTokensRevokedMsg struct {
	identityID string
	name       string
	err        error
}

type auditLoadedMsg struct {
	events []client.AuditEvent
	err    error
}

type statusLoadedMsg struct {
	status client.VaultStatusResponse
	err    error
}

type whoAmILoadedMsg struct {
	whoAmI client.WhoAmIResponse
	err    error
}

type clipboardCopiedMsg struct {
	label string
	err   error
}

func (m *Model) copyToClipboardCmd(label, value string) tea.Cmd {
	writer := m.clipboardWriter
	return func() tea.Msg {
		if writer == nil {
			return clipboardCopiedMsg{err: errors.New("clipboard writer not configured")}
		}
		if err := writer(value); err != nil {
			return clipboardCopiedMsg{err: err}
		}
		return clipboardCopiedMsg{label: label}
	}
}

func writeSystemClipboard(value string) error {
	type clipboardCommand struct {
		name string
		args []string
	}
	var candidates []clipboardCommand
	switch runtime.GOOS {
	case "darwin":
		candidates = []clipboardCommand{{name: "pbcopy"}}
	default:
		candidates = []clipboardCommand{
			{name: "wl-copy"},
			{name: "xclip", args: []string{"-selection", "clipboard"}},
			{name: "xsel", args: []string{"--clipboard", "--input"}},
			{name: "pbcopy"},
		}
	}

	for _, candidate := range candidates {
		binaryPath, err := exec.LookPath(candidate.name)
		if err != nil {
			continue
		}
		command := exec.Command(binaryPath, candidate.args...)
		command.Stdin = strings.NewReader(value)
		if runErr := command.Run(); runErr != nil {
			return fmt.Errorf("clipboard copy via %s failed: %w", candidate.name, runErr)
		}
		return nil
	}
	return errors.New("clipboard unavailable (install pbcopy, wl-copy, or xclip)")
}

// Shared helpers.

func clampIndex(index, length int) int {
	if length <= 0 {
		return 0
	}
	if index < 0 {
		return 0
	}
	if index >= length {
		return length - 1
	}
	return index
}

func visibleWindow(selected, total, maxVisible int) (int, int) {
	if total <= 0 || maxVisible <= 0 {
		return 0, 0
	}
	if total <= maxVisible {
		return 0, total
	}
	start := max(selected-maxVisible/2, 0)
	end := start + maxVisible
	if end > total {
		end = total
		start = end - maxVisible
	}
	return start, end
}

func truncateText(text string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return text
	}
	if maxRunes == 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}

func fuzzyMatch(query, target string) bool {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return true
	}
	lowerQuery := strings.ToLower(trimmed)
	lowerTarget := strings.ToLower(target)
	if strings.Contains(lowerTarget, lowerQuery) {
		return true
	}
	queryRunes := []rune(lowerQuery)
	queryIndex := 0
	for _, targetRune := range lowerTarget {
		if targetRune == queryRunes[queryIndex] {
			queryIndex++
			if queryIndex == len(queryRunes) {
				return true
			}
		}
	}
	return false
}

func normalizeFolderPath(rawPath string) string {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}

func formatByteSize(byteLength int) string {
	switch {
	case byteLength < 1024:
		return fmt.Sprintf("%dB", byteLength)
	case byteLength < 1024*1024:
		return fmt.Sprintf("%.1fKB", float64(byteLength)/1024)
	default:
		return fmt.Sprintf("%.1fMB", float64(byteLength)/(1024*1024))
	}
}

func formatTimestampShort(timestamp time.Time) string {
	if timestamp.IsZero() {
		return "-"
	}
	return timestamp.UTC().Format("2006-01-02 15:04")
}

func formatDurationSeconds(seconds int64) string {
	if seconds <= 0 {
		return "0s"
	}
	duration := time.Duration(seconds) * time.Second
	days := duration / (24 * time.Hour)
	duration %= 24 * time.Hour
	hours := duration / time.Hour
	duration %= time.Hour
	minutes := duration / time.Minute
	secs := (duration % time.Minute) / time.Second
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm %ds", hours, minutes, secs)
	}
	if minutes > 0 {
		return fmt.Sprintf("%dm %ds", minutes, secs)
	}
	return fmt.Sprintf("%ds", secs)
}

func formatDisplaySecret(raw []byte) string {
	if len(raw) == 0 {
		return "(empty)"
	}
	if !utf8.Valid(raw) {
		return fmt.Sprintf("<binary %d bytes>", len(raw))
	}
	for _, character := range string(raw) {
		if character != '\n' && character != '\r' && character != '\t' && unicode.IsControl(character) {
			return fmt.Sprintf("<binary %d bytes>", len(raw))
		}
	}
	singleLine := strings.ReplaceAll(string(raw), "\r\n", "\\n")
	singleLine = strings.ReplaceAll(singleLine, "\n", "\\n")
	return singleLine
}

func splitCommaList(raw string) []string {
	var result []string
	for part := range strings.SplitSeq(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func toModelIdentity(identity client.Identity) model.Identity {
	rules := make([]model.PolicyRule, 0, len(identity.Policies))
	for _, rule := range identity.Policies {
		actions := make([]model.Action, 0, len(rule.Actions))
		for _, action := range rule.Actions {
			actions = append(actions, model.Action(action))
		}
		rules = append(rules, model.PolicyRule{
			Effect:       model.PolicyEffect(rule.Effect),
			Projects:     append([]string(nil), rule.Projects...),
			Environments: append([]string(nil), rule.Environments...),
			Paths:        append([]string(nil), rule.Paths...),
			Actions:      actions,
		})
	}
	var oidcConfig *model.OIDCConfig
	if identity.OIDC != nil {
		claimsCopy := make(map[string][]string, len(identity.OIDC.Claims))
		for key, values := range identity.OIDC.Claims {
			claimsCopy[key] = append([]string(nil), values...)
		}
		oidcConfig = &model.OIDCConfig{
			Provider: identity.OIDC.Provider,
			Issuer:   identity.OIDC.Issuer,
			JWKSURL:  identity.OIDC.JWKSURL,
			Audience: identity.OIDC.Audience,
			Subject:  identity.OIDC.Subject,
			Claims:   claimsCopy,
		}
	}
	return model.Identity{
		ID:              identity.ID,
		Name:            identity.Name,
		Description:     identity.Description,
		AuthType:        model.AuthType(identity.AuthType),
		IsAdmin:         identity.IsAdmin,
		Disabled:        identity.Disabled,
		NetworkScope:    model.NetworkScope(identity.NetworkScope),
		AllowedCIDRs:    append([]string(nil), identity.AllowedCIDRs...),
		TokenTTLSeconds: identity.TokenTTLSeconds,
		MaxTTLSeconds:   identity.MaxTTLSeconds,
		Policies:        rules,
		OIDC:            oidcConfig,
	}
}

func fromModelPolicyRule(rule model.PolicyRule) client.PolicyRule {
	actions := make([]string, 0, len(rule.Actions))
	for _, action := range rule.Actions {
		actions = append(actions, string(action))
	}
	return client.PolicyRule{
		Effect:       string(rule.Effect),
		Projects:     append([]string(nil), rule.Projects...),
		Environments: append([]string(nil), rule.Environments...),
		Paths:        append([]string(nil), rule.Paths...),
		Actions:      actions,
	}
}

func fromModelOIDCConfig(config *model.OIDCConfig) *client.OIDCConfig {
	if config == nil {
		return nil
	}
	claimsCopy := make(map[string][]string, len(config.Claims))
	for key, values := range config.Claims {
		claimsCopy[key] = append([]string(nil), values...)
	}
	return &client.OIDCConfig{
		Provider: config.Provider,
		Issuer:   config.Issuer,
		JWKSURL:  config.JWKSURL,
		Audience: config.Audience,
		Subject:  config.Subject,
		Claims:   claimsCopy,
	}
}

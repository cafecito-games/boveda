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
	"github.com/cafecito-games/boveda/server/internal/auth"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/policy"
)

type textField struct {
	prompt      string
	placeholder string
	value       []rune
	cursor      int
	focused     bool
	charLimit   int
	width       int
}

func newTextField(placeholder, initialValue string, charLimit int) textField {
	runes := []rune(initialValue)
	return textField{
		placeholder: placeholder,
		value:       runes,
		cursor:      len(runes),
		charLimit:   charLimit,
		width:       54,
	}
}

func (field *textField) Value() string {
	return string(field.value)
}

func (field *textField) SetValue(value string) {
	field.value = []rune(value)
	field.cursor = len(field.value)
}

func (field *textField) CursorEnd() {
	field.cursor = len(field.value)
}

func (field *textField) Focus() {
	field.focused = true
}

func (field *textField) Blur() {
	field.focused = false
}

func (field *textField) Update(keyMessage tea.KeyMsg) {
	switch keyMessage.Type {
	case tea.KeyLeft:
		if field.cursor > 0 {
			field.cursor--
		}
	case tea.KeyRight:
		if field.cursor < len(field.value) {
			field.cursor++
		}
	case tea.KeyHome, tea.KeyCtrlA:
		field.cursor = 0
	case tea.KeyEnd, tea.KeyCtrlE:
		field.cursor = len(field.value)
	case tea.KeyCtrlU:
		field.value = field.value[field.cursor:]
		field.cursor = 0
	case tea.KeyBackspace:
		if field.cursor > 0 && len(field.value) > 0 {
			field.value = append(field.value[:field.cursor-1], field.value[field.cursor:]...)
			field.cursor--
		}
	case tea.KeyDelete:
		if field.cursor < len(field.value) {
			field.value = append(field.value[:field.cursor], field.value[field.cursor+1:]...)
		}
	case tea.KeySpace:
		field.insertRunes([]rune{' '})
	case tea.KeyRunes:
		field.insertRunes(keyMessage.Runes)
	}
}

func (field *textField) insertRunes(incoming []rune) {
	if len(incoming) == 0 {
		return
	}
	if field.charLimit > 0 {
		remaining := field.charLimit - len(field.value)
		if remaining <= 0 {
			return
		}
		if len(incoming) > remaining {
			incoming = incoming[:remaining]
		}
	}
	updated := make([]rune, 0, len(field.value)+len(incoming))
	updated = append(updated, field.value[:field.cursor]...)
	updated = append(updated, incoming...)
	updated = append(updated, field.value[field.cursor:]...)
	field.value = updated
	field.cursor += len(incoming)
}

func (field textField) View() string {
	placeholderStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#64748B"))
	cursorGlyph := lipgloss.NewStyle().Foreground(lipgloss.Color("#38BDF8")).Bold(true).Render("▌")

	if len(field.value) == 0 {
		if field.focused {
			return field.prompt + cursorGlyph + placeholderStyle.Render(field.placeholder)
		}
		return field.prompt + placeholderStyle.Render(field.placeholder)
	}
	if !field.focused {
		return field.prompt + string(field.value)
	}
	before := string(field.value[:field.cursor])
	after := string(field.value[field.cursor:])
	return field.prompt + before + cursorGlyph + after
}

type modalKind int

const (
	modalNone modalKind = iota
	modalCreateSecret
	modalEditSecret
	modalCreateFolder
	modalCreateProject
	modalVersionHistory
	modalConfirmDeleteSecret
	modalCreateIdentity
	modalClientSecret
	modalSnippet
	modalConfirmRevokeTokens
	modalConfirmDeleteIdentity
)

type identityWizardMode int

const (
	identityModeUniversal identityWizardMode = iota
	identityModeGitHubOIDC
)

var snippetFormats = []string{
	"github-actions",
	"github-actions-cli",
	"github-actions-curl",
	"universal-cli",
}

type modalState struct {
	kind       modalKind
	focusIndex int
	inputs     []textField
	labels     []string
	validation string
	loading    bool

	project     string
	environment string
	folderPath  string
	secretName  string

	versions      []client.SecretVersionSummary
	currentVer    int
	versionCursor int

	identityMode identityWizardMode

	targetIdentity client.Identity
	mintedSecret   client.CreateClientSecretResponse
	mintedForName  string

	snippetFormatIndex int
	snippetText        string
}

func makeTextInput(placeholder, initialValue string, charLimit int) textField {
	return newTextField(placeholder, initialValue, charLimit)
}

func (m *Model) closeModal() {
	m.modal = modalState{}
}

func (m *Model) focusModalInput(index int) tea.Cmd {
	for inputIndex := range m.modal.inputs {
		if inputIndex == index {
			m.modal.inputs[inputIndex].Focus()
		} else {
			m.modal.inputs[inputIndex].Blur()
		}
	}
	return nil
}

// Openers for Explorer modals.

func (m *Model) openCreateSecretModal() (tea.Model, tea.Cmd) {
	if m.explorer.activeProject == "" || m.explorer.activeEnvironment == "" {
		m.lastError = "Select a project and environment before creating a secret"
		return m, nil
	}
	m.modal = modalState{
		kind:        modalCreateSecret,
		focusIndex:  0,
		project:     m.explorer.activeProject,
		environment: m.explorer.activeEnvironment,
		folderPath:  normalizeFolderPath(m.explorer.activeFolder),
		labels:      []string{"Name", "Value", "Notes (optional)"},
		inputs: []textField{
			makeTextInput("DATABASE_URL", "", 256),
			makeTextInput("secret value", "", 4096),
			makeTextInput("optional description or rotation notes", "", 512),
		},
	}
	return m, m.focusModalInput(0)
}

func (m *Model) openEditSecretModal() (tea.Model, tea.Cmd) {
	secret, ok := m.explorer.selectedSecret()
	if !ok {
		m.statusMessage = "No secret selected"
		return m, nil
	}
	folderPath := secret.Path
	if folderPath == "" {
		folderPath = m.explorer.activeFolder
	}
	key := secretCacheKey(m.explorer.activeProject, m.explorer.activeEnvironment, folderPath, secret.Name)
	cached, hasCached := m.explorer.revealed[key]

	initialValue := ""
	if hasCached {
		initialValue = cached.raw
	}

	m.modal = modalState{
		kind:        modalEditSecret,
		focusIndex:  0,
		project:     m.explorer.activeProject,
		environment: m.explorer.activeEnvironment,
		folderPath:  normalizeFolderPath(folderPath),
		secretName:  secret.Name,
		loading:     !hasCached,
		labels:      []string{"Value", "Notes (optional)"},
		inputs: []textField{
			makeTextInput("secret value", initialValue, 4096),
			makeTextInput("optional notes", secret.Notes, 512),
		},
	}
	blinkCmd := m.focusModalInput(0)
	if !hasCached {
		return m, tea.Batch(blinkCmd, m.fetchSecretCmd(m.modal.project, m.modal.environment, m.modal.folderPath, secret.Name, secretActionEdit))
	}
	return m, blinkCmd
}

func (m *Model) openCreateFolderModal() (tea.Model, tea.Cmd) {
	if m.explorer.activeProject == "" || m.explorer.activeEnvironment == "" {
		m.lastError = "Select a project and environment before creating a folder"
		return m, nil
	}
	seed := "/"
	if current := normalizeFolderPath(m.explorer.activeFolder); current != "/" {
		seed = current + "/"
	}
	m.modal = modalState{
		kind:        modalCreateFolder,
		focusIndex:  0,
		project:     m.explorer.activeProject,
		environment: m.explorer.activeEnvironment,
		labels:      []string{"Folder Path"},
		inputs: []textField{
			makeTextInput("/deploy/prod", seed, 256),
		},
	}
	return m, m.focusModalInput(0)
}

func (m *Model) openCreateProjectModal() (tea.Model, tea.Cmd) {
	m.modal = modalState{
		kind:       modalCreateProject,
		focusIndex: 0,
		labels:     []string{"Project Slug", "Display Name (optional)", "Environments (comma-separated)"},
		inputs: []textField{
			makeTextInput("uzirctl", "", 128),
			makeTextInput("Uzir Control Plane", "", 256),
			makeTextInput("prod,dev", "prod,dev", 256),
		},
	}
	return m, m.focusModalInput(0)
}

func (m *Model) openVersionHistoryModal() (tea.Model, tea.Cmd) {
	secret, ok := m.explorer.selectedSecret()
	if !ok {
		m.statusMessage = "No secret selected"
		return m, nil
	}
	folderPath := secret.Path
	if folderPath == "" {
		folderPath = m.explorer.activeFolder
	}
	m.modal = modalState{
		kind:        modalVersionHistory,
		project:     m.explorer.activeProject,
		environment: m.explorer.activeEnvironment,
		folderPath:  normalizeFolderPath(folderPath),
		secretName:  secret.Name,
		loading:     true,
	}
	source := m.dataSource
	project := m.modal.project
	environment := m.modal.environment
	path := m.modal.folderPath
	name := m.modal.secretName
	return m, func() tea.Msg {
		if source == nil {
			return secretVersionsLoadedMsg{}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		response, err := source.ListSecretVersions(ctx, project, environment, path, name, false)
		return secretVersionsLoadedMsg{response: response, err: err}
	}
}

func (m *Model) openDeleteSecretModal() (tea.Model, tea.Cmd) {
	secret, ok := m.explorer.selectedSecret()
	if !ok {
		m.statusMessage = "No secret selected"
		return m, nil
	}
	folderPath := secret.Path
	if folderPath == "" {
		folderPath = m.explorer.activeFolder
	}
	m.modal = modalState{
		kind:        modalConfirmDeleteSecret,
		project:     m.explorer.activeProject,
		environment: m.explorer.activeEnvironment,
		folderPath:  normalizeFolderPath(folderPath),
		secretName:  secret.Name,
	}
	return m, nil
}

// Openers for Identity modals.

func (m *Model) openCreateIdentityModal() (tea.Model, tea.Cmd) {
	m.modal = modalState{
		kind:         modalCreateIdentity,
		identityMode: identityModeUniversal,
		focusIndex:   0,
	}
	m.configureIdentityWizardInputs()
	return m, nil
}

func (m *Model) configureIdentityWizardInputs() {
	existingName := ""
	if len(m.modal.inputs) > 0 {
		existingName = m.modal.inputs[0].Value()
	}

	if m.modal.identityMode == identityModeGitHubOIDC {
		m.modal.labels = []string{
			"Name",
			"GitHub Repo (owner/repo)",
			"Refs (comma-separated)",
			"Environments (comma-separated)",
			"Allow Policy (project:env:path=actions)",
			"Deny Policy (optional)",
		}
		m.modal.inputs = []textField{
			makeTextInput("gh-infra-plan", existingName, 128),
			makeTextInput("cafecito-games/uzir", "", 256),
			makeTextInput("refs/heads/main", "refs/heads/main", 256),
			makeTextInput("production,infrastructure-plan", "", 256),
			makeTextInput("uzirctl:prod:/**=read,list", "", 512),
			makeTextInput("uzirctl:prod:/client/**=*", "", 512),
		}
	} else {
		m.modal.labels = []string{
			"Name",
			"Description (optional)",
			"Network Scope (private_only | any)",
			"Allow Policy (project:env:path=actions)",
			"Deny Policy (optional)",
		}
		m.modal.inputs = []textField{
			makeTextInput("uzirctl-agent", existingName, 128),
			makeTextInput("Machine identity for production", "", 256),
			makeTextInput("private_only", client.NetworkScopePrivateOnly, 64),
			makeTextInput("uzirctl:prod:/**=read,list", "", 512),
			makeTextInput("uzirctl:prod:/client/**=*", "", 512),
		}
	}
	m.modal.validation = ""
	if m.modal.focusIndex > len(m.modal.inputs) {
		m.modal.focusIndex = 0
	}
	m.syncIdentityWizardFocus()
}

func (m *Model) syncIdentityWizardFocus() tea.Cmd {
	if m.modal.focusIndex == 0 {
		return m.focusModalInput(-1)
	}
	return m.focusModalInput(m.modal.focusIndex - 1)
}

func (m *Model) openSnippetModal() (tea.Model, tea.Cmd) {
	selected, ok := m.identities.selected()
	if !ok {
		m.statusMessage = "No identity selected"
		return m, nil
	}
	formatIndex := 0
	if selected.AuthType != client.AuthTypeOIDC {
		formatIndex = 2 // universal-cli
	}
	m.modal = modalState{
		kind:               modalSnippet,
		targetIdentity:     selected,
		snippetFormatIndex: formatIndex,
	}
	m.refreshSnippetText()
	return m, nil
}

func (m *Model) refreshSnippetText() {
	format := snippetFormats[m.modal.snippetFormatIndex%len(snippetFormats)]
	text, err := auth.GenerateSnippet(toModelIdentity(m.modal.targetIdentity), m.effectivePublicURL(), format)
	if err != nil {
		m.modal.snippetText = "Failed to generate snippet: " + err.Error()
		return
	}
	m.modal.snippetText = text
}

func (m *Model) openRevokeTokensModal() (tea.Model, tea.Cmd) {
	selected, ok := m.identities.selected()
	if !ok {
		m.statusMessage = "No identity selected"
		return m, nil
	}
	m.modal = modalState{
		kind:           modalConfirmRevokeTokens,
		targetIdentity: selected,
	}
	return m, nil
}

func (m *Model) openDeleteIdentityModal() (tea.Model, tea.Cmd) {
	selected, ok := m.identities.selected()
	if !ok {
		m.statusMessage = "No identity selected"
		return m, nil
	}
	m.modal = modalState{
		kind:           modalConfirmDeleteIdentity,
		targetIdentity: selected,
	}
	return m, nil
}

// Modal key handling.

func (m *Model) handleModalKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := keyMessage.String()
	if key == "esc" {
		m.closeModal()
		return m, nil
	}

	switch m.modal.kind {
	case modalCreateSecret, modalEditSecret, modalCreateFolder, modalCreateProject:
		return m.handleSimpleFormModalKey(keyMessage)
	case modalVersionHistory:
		return m.handleVersionHistoryKey(keyMessage)
	case modalConfirmDeleteSecret:
		return m.handleConfirmDeleteSecretKey(key)
	case modalCreateIdentity:
		return m.handleCreateIdentityModalKey(keyMessage)
	case modalClientSecret:
		return m.handleClientSecretModalKey(key)
	case modalSnippet:
		return m.handleSnippetModalKey(key)
	case modalConfirmRevokeTokens:
		return m.handleConfirmRevokeTokensKey(key)
	case modalConfirmDeleteIdentity:
		return m.handleConfirmDeleteIdentityKey(key)
	}
	return m, nil
}

func (m *Model) handleSimpleFormModalKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := keyMessage.String()
	switch key {
	case "tab", "down":
		if len(m.modal.inputs) > 0 {
			m.modal.focusIndex = (m.modal.focusIndex + 1) % len(m.modal.inputs)
			return m, m.focusModalInput(m.modal.focusIndex)
		}
		return m, nil
	case "shift+tab", "up":
		if len(m.modal.inputs) > 0 {
			m.modal.focusIndex = (m.modal.focusIndex - 1 + len(m.modal.inputs)) % len(m.modal.inputs)
			return m, m.focusModalInput(m.modal.focusIndex)
		}
		return m, nil
	case "enter":
		return m.submitSimpleFormModal()
	}

	if m.modal.focusIndex >= 0 && m.modal.focusIndex < len(m.modal.inputs) {
		m.modal.inputs[m.modal.focusIndex].Update(keyMessage)
		m.modal.validation = ""
		return m, nil
	}
	return m, nil
}

func (m *Model) submitSimpleFormModal() (tea.Model, tea.Cmd) {
	source := m.dataSource
	switch m.modal.kind {
	case modalCreateSecret:
		name := strings.TrimSpace(m.modal.inputs[0].Value())
		value := m.modal.inputs[1].Value()
		notes := strings.TrimSpace(m.modal.inputs[2].Value())
		if name == "" {
			m.modal.validation = "Secret name is required"
			return m, nil
		}
		project := m.modal.project
		environment := m.modal.environment
		folderPath := m.modal.folderPath
		encodedValue, encoding := client.EncodeSecretBytes([]byte(value))
		m.loading = true
		return m, func() tea.Msg {
			if source == nil {
				return secretSavedMsg{}
			}
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()
			item, err := source.PutSecret(ctx, project, environment, name, client.PutSecretRequest{
				Path:          folderPath,
				Value:         encodedValue,
				Encoding:      encoding,
				Notes:         notes,
				CreateFolders: true,
			})
			return secretSavedMsg{item: item, isUpdated: false, err: err}
		}

	case modalEditSecret:
		if m.modal.loading {
			m.modal.validation = "Still loading current secret value..."
			return m, nil
		}
		value := m.modal.inputs[0].Value()
		notes := strings.TrimSpace(m.modal.inputs[1].Value())
		project := m.modal.project
		environment := m.modal.environment
		folderPath := m.modal.folderPath
		name := m.modal.secretName
		encodedValue, encoding := client.EncodeSecretBytes([]byte(value))
		m.loading = true
		return m, func() tea.Msg {
			if source == nil {
				return secretSavedMsg{}
			}
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()
			item, err := source.PutSecret(ctx, project, environment, name, client.PutSecretRequest{
				Path:          folderPath,
				Value:         encodedValue,
				Encoding:      encoding,
				Notes:         notes,
				CreateFolders: true,
			})
			return secretSavedMsg{item: item, isUpdated: true, err: err}
		}

	case modalCreateFolder:
		folderPath := normalizeFolderPath(m.modal.inputs[0].Value())
		if folderPath == "/" {
			m.modal.validation = "Enter a subfolder path (for example /deploy)"
			return m, nil
		}
		project := m.modal.project
		environment := m.modal.environment
		m.loading = true
		return m, func() tea.Msg {
			if source == nil {
				return folderCreatedMsg{}
			}
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()
			folder, err := source.CreateFolder(ctx, project, environment, folderPath)
			return folderCreatedMsg{project: project, environment: environment, folder: folder, err: err}
		}

	case modalCreateProject:
		slug := strings.TrimSpace(m.modal.inputs[0].Value())
		displayName := strings.TrimSpace(m.modal.inputs[1].Value())
		environments := splitCommaList(m.modal.inputs[2].Value())
		if slug == "" {
			m.modal.validation = "Project slug is required"
			return m, nil
		}
		if len(environments) == 0 {
			environments = []string{"prod", "dev"}
		}
		m.loading = true
		return m, func() tea.Msg {
			if source == nil {
				return projectCreatedMsg{}
			}
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()
			project, err := source.CreateProject(ctx, client.CreateProjectRequest{
				Slug:         slug,
				DisplayName:  displayName,
				Environments: environments,
			})
			return projectCreatedMsg{project: project, err: err}
		}
	}
	return m, nil
}

func (m *Model) handleVersionHistoryKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch keyMessage.String() {
	case "j", "down":
		if len(m.modal.versions) > 0 {
			m.modal.versionCursor = clampIndex(m.modal.versionCursor+1, len(m.modal.versions))
		}
		return m, nil
	case "k", "up":
		if len(m.modal.versions) > 0 {
			m.modal.versionCursor = clampIndex(m.modal.versionCursor-1, len(m.modal.versions))
		}
		return m, nil
	case "enter", "b":
		if len(m.modal.versions) == 0 {
			return m, nil
		}
		selected := m.modal.versions[clampIndex(m.modal.versionCursor, len(m.modal.versions))]
		source := m.dataSource
		project := m.modal.project
		environment := m.modal.environment
		folderPath := m.modal.folderPath
		name := m.modal.secretName
		targetVersion := selected.Version
		m.loading = true
		return m, func() tea.Msg {
			if source == nil {
				return secretRolledBackMsg{targetVersion: targetVersion}
			}
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()
			item, err := source.RollbackSecret(ctx, project, environment, name, client.RollbackSecretRequest{
				Path:          folderPath,
				TargetVersion: targetVersion,
			})
			return secretRolledBackMsg{item: item, targetVersion: targetVersion, err: err}
		}
	}
	return m, nil
}

func (m *Model) handleConfirmDeleteSecretKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "n":
		m.closeModal()
		return m, nil
	case "y", "enter":
		source := m.dataSource
		project := m.modal.project
		environment := m.modal.environment
		folderPath := m.modal.folderPath
		name := m.modal.secretName
		m.loading = true
		return m, func() tea.Msg {
			if source == nil {
				return secretDeletedMsg{project: project, environment: environment, folderPath: folderPath, name: name}
			}
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()
			err := source.DeleteSecret(ctx, project, environment, folderPath, name)
			return secretDeletedMsg{project: project, environment: environment, folderPath: folderPath, name: name, err: err}
		}
	}
	return m, nil
}

func (m *Model) handleCreateIdentityModalKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := keyMessage.String()
	totalFields := 1 + len(m.modal.inputs)

	switch key {
	case "ctrl+o":
		if m.modal.identityMode == identityModeUniversal {
			m.modal.identityMode = identityModeGitHubOIDC
		} else {
			m.modal.identityMode = identityModeUniversal
		}
		m.configureIdentityWizardInputs()
		return m, m.syncIdentityWizardFocus()

	case "tab", "down":
		m.modal.focusIndex = (m.modal.focusIndex + 1) % totalFields
		return m, m.syncIdentityWizardFocus()

	case "shift+tab", "up":
		m.modal.focusIndex = (m.modal.focusIndex - 1 + totalFields) % totalFields
		return m, m.syncIdentityWizardFocus()

	case "enter":
		return m.submitCreateIdentityModal()
	}

	if m.modal.focusIndex == 0 {
		switch key {
		case "left", "right", "h", "l", " ":
			if m.modal.identityMode == identityModeUniversal {
				m.modal.identityMode = identityModeGitHubOIDC
			} else {
				m.modal.identityMode = identityModeUniversal
			}
			m.configureIdentityWizardInputs()
		}
		return m, nil
	}

	inputIndex := m.modal.focusIndex - 1
	if inputIndex >= 0 && inputIndex < len(m.modal.inputs) {
		m.modal.inputs[inputIndex].Update(keyMessage)
		m.modal.validation = ""
		return m, nil
	}
	return m, nil
}

func (m *Model) submitCreateIdentityModal() (tea.Model, tea.Cmd) {
	name := strings.TrimSpace(m.modal.inputs[0].Value())
	if name == "" {
		m.modal.validation = "Identity name is required"
		return m, nil
	}

	var request client.CreateIdentityRequest
	var allowSpec, denySpec string

	if m.modal.identityMode == identityModeGitHubOIDC {
		repo := strings.TrimSpace(m.modal.inputs[1].Value())
		refs := splitCommaList(m.modal.inputs[2].Value())
		environments := splitCommaList(m.modal.inputs[3].Value())
		allowSpec = strings.TrimSpace(m.modal.inputs[4].Value())
		denySpec = strings.TrimSpace(m.modal.inputs[5].Value())

		oidcConfig, err := auth.BuildGitHubOIDCConfig(auth.GitHubOIDCOptions{
			Repo:         repo,
			Refs:         refs,
			Environments: environments,
			Audience:     m.effectivePublicURL(),
		})
		if err != nil {
			m.modal.validation = err.Error()
			return m, nil
		}

		request = client.CreateIdentityRequest{
			Name:         name,
			Description:  fmt.Sprintf("GitHub Actions OIDC (%s)", repo),
			AuthType:     client.AuthTypeOIDC,
			NetworkScope: client.NetworkScopeAny,
			OIDC:         fromModelOIDCConfig(oidcConfig),
		}
	} else {
		description := strings.TrimSpace(m.modal.inputs[1].Value())
		scope := strings.TrimSpace(m.modal.inputs[2].Value())
		if scope == "" {
			scope = client.NetworkScopePrivateOnly
		}
		if scope != client.NetworkScopePrivateOnly && scope != client.NetworkScopeAny {
			m.modal.validation = "Network scope must be private_only or any"
			return m, nil
		}
		allowSpec = strings.TrimSpace(m.modal.inputs[3].Value())
		denySpec = strings.TrimSpace(m.modal.inputs[4].Value())

		request = client.CreateIdentityRequest{
			Name:         name,
			Description:  description,
			AuthType:     client.AuthTypeUniversal,
			NetworkScope: scope,
		}
	}

	var rules []client.PolicyRule
	if allowSpec != "" {
		parsedAllow, err := policy.ParsePolicyFlag(model.PolicyEffectAllow, allowSpec)
		if err != nil {
			m.modal.validation = err.Error()
			return m, nil
		}
		rules = append(rules, fromModelPolicyRule(parsedAllow))
	}
	if denySpec != "" {
		parsedDeny, err := policy.ParsePolicyFlag(model.PolicyEffectDeny, denySpec)
		if err != nil {
			m.modal.validation = err.Error()
			return m, nil
		}
		rules = append(rules, fromModelPolicyRule(parsedDeny))
	}
	request.Policies = rules

	source := m.dataSource
	m.loading = true
	return m, func() tea.Msg {
		if source == nil {
			return identityCreatedMsg{}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		created, err := source.CreateIdentity(ctx, request)
		return identityCreatedMsg{identity: created, err: err}
	}
}

func (m *Model) handleClientSecretModalKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "enter":
		m.closeModal()
		return m, nil
	case "c":
		return m, m.copyToClipboardCmd("Copied client secret to clipboard", m.modal.mintedSecret.ClientSecret)
	}
	return m, nil
}

func (m *Model) handleSnippetModalKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "tab", "right", "l":
		m.modal.snippetFormatIndex = (m.modal.snippetFormatIndex + 1) % len(snippetFormats)
		m.refreshSnippetText()
		return m, nil
	case "shift+tab", "left", "h":
		m.modal.snippetFormatIndex = (m.modal.snippetFormatIndex - 1 + len(snippetFormats)) % len(snippetFormats)
		m.refreshSnippetText()
		return m, nil
	case "c":
		format := snippetFormats[m.modal.snippetFormatIndex%len(snippetFormats)]
		return m, m.copyToClipboardCmd(fmt.Sprintf("Copied %s snippet to clipboard", format), m.modal.snippetText)
	}
	return m, nil
}

func (m *Model) handleConfirmRevokeTokensKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "n":
		m.closeModal()
		return m, nil
	case "y", "enter":
		source := m.dataSource
		identityID := m.modal.targetIdentity.ID
		identityName := m.modal.targetIdentity.Name
		m.loading = true
		return m, func() tea.Msg {
			if source == nil {
				return identityTokensRevokedMsg{identityID: identityID, name: identityName}
			}
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()
			err := source.RevokeIdentityTokens(ctx, identityID)
			return identityTokensRevokedMsg{identityID: identityID, name: identityName, err: err}
		}
	}
	return m, nil
}

func (m *Model) handleConfirmDeleteIdentityKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "n":
		m.closeModal()
		return m, nil
	case "y", "enter":
		source := m.dataSource
		identityID := m.modal.targetIdentity.ID
		identityName := m.modal.targetIdentity.Name
		m.loading = true
		return m, func() tea.Msg {
			if source == nil {
				return identityDeletedMsg{identityID: identityID, name: identityName}
			}
			ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
			defer cancel()
			err := source.DeleteIdentity(ctx, identityID)
			return identityDeletedMsg{identityID: identityID, name: identityName, err: err}
		}
	}
	return m, nil
}

// Async completion handlers for modal operations.

func (m *Model) handleSecretSaved(message secretSavedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		m.modal.validation = m.lastError
		return m, nil
	}
	project := m.modal.project
	environment := m.modal.environment
	folderPath := m.modal.folderPath
	secretKey := secretCacheKey(project, environment, folderPath, message.item.Name)
	delete(m.explorer.revealed, secretKey)
	m.closeModal()

	if message.isUpdated {
		m.statusMessage = fmt.Sprintf("Updated secret %s (v%d)", message.item.Name, message.item.Version)
	} else {
		m.statusMessage = fmt.Sprintf("Created secret %s (v%d)", message.item.Name, message.item.Version)
	}
	m.loading = true
	return m, tea.Batch(
		m.loadFoldersCmd(project, environment),
		m.loadSecretsCmd(project, environment, folderPath),
	)
}

func (m *Model) handleSecretDeleted(message secretDeletedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		m.modal.validation = m.lastError
		return m, nil
	}
	delete(m.explorer.revealed, secretCacheKey(message.project, message.environment, message.folderPath, message.name))
	m.closeModal()
	m.statusMessage = fmt.Sprintf("Deleted secret %s", message.name)
	m.loading = true
	return m, tea.Batch(
		m.loadFoldersCmd(message.project, message.environment),
		m.loadSecretsCmd(message.project, message.environment, message.folderPath),
	)
}

func (m *Model) handleFolderCreated(message folderCreatedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		m.modal.validation = m.lastError
		return m, nil
	}
	createdPath := normalizeFolderPath(message.folder.Path)
	m.closeModal()
	m.explorer.activeProject = message.project
	m.explorer.activeEnvironment = message.environment
	m.explorer.activeFolder = createdPath
	m.statusMessage = fmt.Sprintf("Created folder %s", createdPath)
	m.loading = true
	return m, tea.Batch(
		m.loadFoldersCmd(message.project, message.environment),
		m.loadSecretsCmd(message.project, message.environment, createdPath),
	)
}

func (m *Model) handleProjectCreated(message projectCreatedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		m.modal.validation = m.lastError
		return m, nil
	}
	m.closeModal()
	m.explorer.activeProject = message.project.Slug
	environments := slices.Sorted(maps.Keys(message.project.Environments))
	if len(environments) > 0 {
		m.explorer.activeEnvironment = environments[0]
		m.explorer.activeFolder = "/"
	}
	m.statusMessage = fmt.Sprintf("Created project %s", message.project.Slug)
	m.loading = true
	return m, m.loadProjectsCmd()
}

func (m *Model) handleSecretVersionsLoaded(message secretVersionsLoadedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		m.modal.loading = false
		m.modal.validation = m.lastError
		return m, nil
	}
	versions := slices.Clone(message.response.Versions)
	slices.SortFunc(versions, func(left, right client.SecretVersionSummary) int {
		return right.Version - left.Version
	})
	m.modal.loading = false
	m.modal.versions = versions
	m.modal.currentVer = message.response.CurrentVersion
	m.modal.versionCursor = 0
	return m, nil
}

func (m *Model) handleSecretRolledBack(message secretRolledBackMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		m.modal.validation = m.lastError
		return m, nil
	}
	project := m.modal.project
	environment := m.modal.environment
	folderPath := m.modal.folderPath
	name := m.modal.secretName
	delete(m.explorer.revealed, secretCacheKey(project, environment, folderPath, name))
	m.closeModal()
	m.statusMessage = fmt.Sprintf("Rolled back %s to v%d (now v%d)", name, message.targetVersion, message.item.Version)
	m.loading = true
	return m, m.loadSecretsCmd(project, environment, folderPath)
}

func (m *Model) handleIdentityCreated(message identityCreatedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		m.modal.validation = m.lastError
		return m, nil
	}
	m.closeModal()
	m.statusMessage = fmt.Sprintf("Created identity %s (%s)", message.identity.Name, message.identity.AuthType)
	m.loading = true
	return m, m.loadIdentitiesCmd()
}

func (m *Model) handleIdentityDeleted(message identityDeletedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		m.modal.validation = m.lastError
		return m, nil
	}
	m.closeModal()
	m.statusMessage = fmt.Sprintf("Deleted identity %s", message.name)
	m.loading = true
	return m, m.loadIdentitiesCmd()
}

func (m *Model) handleClientSecretCreated(message clientSecretCreatedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		return m, nil
	}
	m.modal = modalState{
		kind:          modalClientSecret,
		mintedSecret:  message.response,
		mintedForName: message.identityName,
	}
	m.statusMessage = fmt.Sprintf("Minted client secret %s for %s", message.response.Prefix, message.identityName)
	return m, m.loadIdentitiesCmd()
}

func (m *Model) handleIdentityTokensRevoked(message identityTokensRevokedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		m.modal.validation = m.lastError
		return m, nil
	}
	m.closeModal()
	m.statusMessage = fmt.Sprintf("Revoked all active tokens for %s", message.name)
	m.loading = true
	return m, m.loadIdentitiesCmd()
}

// Modal rendering.

func (m *Model) modalFooterHint() string {
	switch m.modal.kind {
	case modalCreateSecret, modalEditSecret, modalCreateFolder, modalCreateProject:
		return "tab/↑↓ switch field  enter submit  esc cancel"
	case modalVersionHistory:
		return "j/k select version  enter/b rollback  esc close"
	case modalConfirmDeleteSecret, modalConfirmRevokeTokens, modalConfirmDeleteIdentity:
		return "y/enter confirm  n/esc cancel"
	case modalCreateIdentity:
		return "←/→ or ctrl+o switch Universal/GitHub OIDC  tab/↑↓ field  enter create  esc cancel"
	case modalClientSecret:
		return "c copy plaintext secret  enter/esc close (shown once)"
	case modalSnippet:
		return "tab/←→ cycle format  c copy snippet  esc close"
	default:
		return "esc close"
	}
}

func (m *Model) renderModal(width int) string {
	modalWidth := min(max(width-6, 46), 88)
	innerWidth := max(modalWidth-6, 38)

	switch m.modal.kind {
	case modalCreateSecret:
		title := fmt.Sprintf("Create Secret in %s/%s %s", m.modal.project, m.modal.environment, m.modal.folderPath)
		return m.renderFormModal(title, modalWidth, false)

	case modalEditSecret:
		title := fmt.Sprintf("Edit Secret %s (%s/%s %s)", m.modal.secretName, m.modal.project, m.modal.environment, m.modal.folderPath)
		return m.renderFormModal(title, modalWidth, m.modal.loading)

	case modalCreateFolder:
		title := fmt.Sprintf("Create Folder in %s/%s", m.modal.project, m.modal.environment)
		return m.renderFormModal(title, modalWidth, false)

	case modalCreateProject:
		return m.renderFormModal("Create Project", modalWidth, false)

	case modalVersionHistory:
		return m.renderVersionHistoryModal(modalWidth, innerWidth)

	case modalConfirmDeleteSecret:
		return m.renderConfirmModal(
			"Delete Secret",
			fmt.Sprintf("Permanently delete secret %s/%s %s/%s?",
				m.modal.project, m.modal.environment, strings.TrimRight(m.modal.folderPath, "/"), m.modal.secretName),
			"This removes all versions of the secret.",
			modalWidth,
		)

	case modalCreateIdentity:
		return m.renderCreateIdentityModal(modalWidth, innerWidth)

	case modalClientSecret:
		return m.renderClientSecretModal(modalWidth, innerWidth)

	case modalSnippet:
		return m.renderSnippetModal(modalWidth, innerWidth)

	case modalConfirmRevokeTokens:
		return m.renderConfirmModal(
			"Revoke Active Tokens",
			fmt.Sprintf("Revoke all active session tokens for %q (%s)?", m.modal.targetIdentity.Name, m.modal.targetIdentity.ID),
			"Workloads using this identity will need to re-authenticate immediately.",
			modalWidth,
		)

	case modalConfirmDeleteIdentity:
		return m.renderConfirmModal(
			"Delete Identity",
			fmt.Sprintf("Permanently delete identity %q (%s)?", m.modal.targetIdentity.Name, m.modal.targetIdentity.ID),
			"All active tokens and client secrets for this identity will stop working immediately.",
			modalWidth,
		)
	}
	return ""
}

func (m *Model) renderFormModal(title string, modalWidth int, loadingValue bool) string {
	lines := []string{
		m.styles.modalTitle.Render(title),
		"",
	}
	if loadingValue {
		lines = append(lines, m.styles.accent.Render("Loading current secret value..."), "")
	}
	for index, input := range m.modal.inputs {
		labelStyle := m.styles.fieldLabel
		prefix := "  "
		if index == m.modal.focusIndex {
			labelStyle = m.styles.fieldLabelActive
			prefix = "▸ "
		}
		lines = append(lines, labelStyle.Render(prefix+m.modal.labels[index]))
		lines = append(lines, "  "+input.View())
	}
	if m.modal.validation != "" {
		lines = append(lines, "", m.styles.errorBadge.Render("Validation: "+m.modal.validation))
	}
	lines = append(lines, "", m.styles.muted.Render("Press tab/↑↓ to move, enter to submit, esc to cancel."))
	return m.styles.modal.Width(modalWidth).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderVersionHistoryModal(modalWidth, innerWidth int) string {
	title := fmt.Sprintf("Version History: %s (%s/%s %s)", m.modal.secretName, m.modal.project, m.modal.environment, m.modal.folderPath)
	lines := []string{
		m.styles.modalTitle.Render(truncateText(title, innerWidth)),
		"",
	}
	if m.modal.loading {
		lines = append(lines, m.styles.accent.Render("Loading version history..."))
	} else if len(m.modal.versions) == 0 {
		lines = append(lines, m.styles.muted.Render("No versions found."))
	} else {
		header := fmt.Sprintf("%-12s %-8s %-17s %-16s %s", "Version", "Size", "Created", "Created By", "Notes")
		lines = append(lines, m.styles.tableHeader.Render(truncateText(header, innerWidth)))
		cursor := clampIndex(m.modal.versionCursor, len(m.modal.versions))
		for index, version := range m.modal.versions {
			verLabel := fmt.Sprintf("v%d", version.Version)
			if version.Version == m.modal.currentVer {
				verLabel += " (cur)"
			}
			row := fmt.Sprintf("%-12s %-8s %-17s %-16s %s",
				verLabel,
				formatByteSize(version.ByteLength),
				formatTimestampShort(version.CreatedAt),
				truncateText(fallbackDash(version.CreatedBy), 16),
				truncateText(fallbackDash(version.Notes), max(innerWidth-56, 8)),
			)
			trimmed := truncateText(row, innerWidth)
			if index == cursor {
				lines = append(lines, m.styles.rowSelected.Width(innerWidth).Render(trimmed))
			} else {
				lines = append(lines, m.styles.rowNormal.Render(trimmed))
			}
		}
	}
	if m.modal.validation != "" {
		lines = append(lines, "", m.styles.errorBadge.Render("Error: "+m.modal.validation))
	}
	lines = append(lines, "", m.styles.muted.Render("Press j/k to select, enter or b to rollback to selected version, esc to close."))
	return m.styles.modal.Width(modalWidth).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderConfirmModal(title, question, detail string, modalWidth int) string {
	lines := []string{
		m.styles.errorBadge.Render(title),
		"",
		question,
		m.styles.muted.Render(detail),
		"",
	}
	if m.modal.validation != "" {
		lines = append(lines, m.styles.errorBadge.Render("Error: "+m.modal.validation), "")
	}
	lines = append(lines, m.styles.warnBadge.Render("[y / enter] Confirm")+"   "+m.styles.muted.Render("[n / esc] Cancel"))
	return m.styles.modalDanger.Width(modalWidth).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderCreateIdentityModal(modalWidth, innerWidth int) string {
	universalPill := m.styles.pillInactive.Render("Universal Auth")
	oidcPill := m.styles.pillInactive.Render("GitHub OIDC Wizard")
	if m.modal.identityMode == identityModeUniversal {
		universalPill = m.styles.pillActive.Render("Universal Auth")
	} else {
		oidcPill = m.styles.pillActive.Render("GitHub OIDC Wizard")
	}

	modePrefix := "  "
	modeLabelStyle := m.styles.fieldLabel
	if m.modal.focusIndex == 0 {
		modePrefix = "▸ "
		modeLabelStyle = m.styles.fieldLabelActive
	}

	lines := []string{
		m.styles.modalTitle.Render("Create Identity"),
		"",
		modeLabelStyle.Render(modePrefix+"Auth Mode (←/→ or ctrl+o to switch):") + "  " + universalPill + "  " + oidcPill,
		"",
	}

	for index, input := range m.modal.inputs {
		labelStyle := m.styles.fieldLabel
		prefix := "  "
		if m.modal.focusIndex == index+1 {
			labelStyle = m.styles.fieldLabelActive
			prefix = "▸ "
		}
		lines = append(lines, labelStyle.Render(prefix+m.modal.labels[index]))
		lines = append(lines, "  "+input.View())
	}

	if m.modal.identityMode == identityModeGitHubOIDC {
		lines = append(lines, "", m.renderOIDCTrustPreview(innerWidth))
	}

	if m.modal.validation != "" {
		lines = append(lines, "", m.styles.errorBadge.Render("Validation: "+m.modal.validation))
	}
	lines = append(lines, "", m.styles.muted.Render("Press tab/↑↓ to move fields, enter to create, esc to cancel."))
	return m.styles.modal.Width(modalWidth).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderOIDCTrustPreview(innerWidth int) string {
	repo := strings.TrimSpace(m.modal.inputs[1].Value())
	refs := splitCommaList(m.modal.inputs[2].Value())
	environments := splitCommaList(m.modal.inputs[3].Value())

	compiled, err := auth.BuildGitHubOIDCConfig(auth.GitHubOIDCOptions{
		Repo:         repo,
		Refs:         refs,
		Environments: environments,
		Audience:     m.effectivePublicURL(),
	})

	previewLines := []string{
		m.styles.panelTitle.Render("Compiled OIDC Trust Preview"),
	}
	if err != nil {
		previewLines = append(previewLines, m.styles.warnBadge.Render(truncateText(err.Error(), max(innerWidth-4, 20))))
	} else {
		previewLines = append(previewLines,
			fmt.Sprintf("issuer:   %s", compiled.Issuer),
			fmt.Sprintf("audience: %s", compiled.Audience),
		)
		for _, claimKey := range slices.Sorted(maps.Keys(compiled.Claims)) {
			previewLines = append(previewLines, fmt.Sprintf("claim.%-12s %s", claimKey+":", strings.Join(compiled.Claims[claimKey], ", ")))
		}
	}
	return m.styles.codeBox.Width(max(innerWidth-2, 30)).Render(strings.Join(previewLines, "\n"))
}

func (m *Model) renderClientSecretModal(modalWidth, innerWidth int) string {
	minted := m.modal.mintedSecret
	lines := []string{
		m.styles.modalTitle.Render(fmt.Sprintf("One-Time Client Secret: %s", m.modal.mintedForName)),
		"",
		m.styles.warnBadge.Render("Copy this secret now — it will never be shown again."),
		"",
		fmt.Sprintf("%s %s", m.styles.fieldLabel.Render("Client ID:    "), minted.ClientID),
		fmt.Sprintf("%s %s", m.styles.fieldLabel.Render("Secret ID:    "), minted.SecretID),
		fmt.Sprintf("%s %s", m.styles.fieldLabel.Render("Prefix:       "), minted.Prefix),
		"",
		m.styles.fieldLabelActive.Render("Client Secret (plaintext):"),
		m.styles.codeBox.Width(max(innerWidth-2, 30)).Render(m.styles.revealedValue.Render(minted.ClientSecret)),
		"",
		m.styles.muted.Render("Press c to copy client secret to clipboard, enter or esc to close."),
	}
	return m.styles.modal.Width(modalWidth).Render(strings.Join(lines, "\n"))
}

func (m *Model) renderSnippetModal(modalWidth, innerWidth int) string {
	tabs := make([]string, len(snippetFormats))
	for index, format := range snippetFormats {
		if index == m.modal.snippetFormatIndex {
			tabs[index] = m.styles.pillActive.Render(format)
		} else {
			tabs[index] = m.styles.pillInactive.Render(format)
		}
	}

	lines := []string{
		m.styles.modalTitle.Render(fmt.Sprintf("Auth Snippet: %s (%s)", m.modal.targetIdentity.Name, m.modal.targetIdentity.ID)),
		"",
		strings.Join(tabs, "  "),
		"",
		m.styles.codeBox.Width(max(innerWidth-2, 30)).Render(strings.TrimRight(m.modal.snippetText, "\n")),
		"",
		m.styles.muted.Render("Press tab / ← → to switch format, c to copy to clipboard, esc to close."),
	}
	return m.styles.modal.Width(modalWidth).Render(strings.Join(lines, "\n"))
}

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

type explorerPane int

const (
	explorerPaneTree explorerPane = iota
	explorerPaneSecrets
)

type treeNodeKind int

const (
	treeNodeProject treeNodeKind = iota
	treeNodeEnvironment
	treeNodeFolder
)

type treeNode struct {
	kind        treeNodeKind
	project     string
	environment string
	folderPath  string
	label       string
	depth       int
	secretCount int
	hasCount    bool
}

type revealedSecret struct {
	raw     string
	display string
}

type explorerState struct {
	focus explorerPane

	projects          []client.Project
	collapsedProjects map[string]bool
	collapsedEnvs     map[string]bool
	folderCache       map[string][]client.FolderInfo

	nodes      []treeNode
	treeCursor int

	activeProject     string
	activeEnvironment string
	activeFolder      string

	secrets      []client.SecretItem
	secretCursor int
	revealed     map[string]revealedSecret

	filterActive bool
	filterInput  textField
}

func newExplorerState() explorerState {
	filter := newTextField("fuzzy filter secrets...", "", 128)
	filter.prompt = "/ "

	return explorerState{
		focus:             explorerPaneTree,
		collapsedProjects: make(map[string]bool),
		collapsedEnvs:     make(map[string]bool),
		folderCache:       make(map[string][]client.FolderInfo),
		activeFolder:      "/",
		revealed:          make(map[string]revealedSecret),
		filterInput:       filter,
	}
}

func envCacheKey(project, environment string) string {
	return project + "\x00" + environment
}

func secretCacheKey(project, environment, folderPath, name string) string {
	return project + "\x00" + environment + "\x00" + normalizeFolderPath(folderPath) + "\x00" + name
}

func (state *explorerState) rebuildTree() {
	var nodes []treeNode
	for _, project := range state.projects {
		nodes = append(nodes, treeNode{
			kind:    treeNodeProject,
			project: project.Slug,
			label:   project.Slug,
			depth:   0,
		})
		if state.collapsedProjects[project.Slug] {
			continue
		}

		environmentNames := slices.Sorted(maps.Keys(project.Environments))
		for _, environmentName := range environmentNames {
			environment := project.Environments[environmentName]
			nodes = append(nodes, treeNode{
				kind:        treeNodeEnvironment,
				project:     project.Slug,
				environment: environmentName,
				folderPath:  "/",
				label:       environmentName,
				depth:       1,
			})
			envKey := envCacheKey(project.Slug, environmentName)
			if state.collapsedEnvs[envKey] {
				continue
			}

			folderCounts := make(map[string]int)
			folderHasCount := make(map[string]bool)
			folderSet := map[string]struct{}{"/": {}}
			if environment != nil {
				for _, folderPath := range environment.Folders {
					folderSet[normalizeFolderPath(folderPath)] = struct{}{}
				}
			}
			for _, info := range state.folderCache[envKey] {
				normalized := normalizeFolderPath(info.Path)
				folderSet[normalized] = struct{}{}
				folderCounts[normalized] = info.SecretCount
				folderHasCount[normalized] = true
			}

			sortedFolders := slices.Sorted(maps.Keys(folderSet))
			for _, folderPath := range sortedFolders {
				depth := 2
				if folderPath != "/" {
					depth += strings.Count(strings.Trim(folderPath, "/"), "/")
				}
				nodes = append(nodes, treeNode{
					kind:        treeNodeFolder,
					project:     project.Slug,
					environment: environmentName,
					folderPath:  folderPath,
					label:       folderPath,
					depth:       depth,
					secretCount: folderCounts[folderPath],
					hasCount:    folderHasCount[folderPath],
				})
			}
		}
	}

	state.nodes = nodes
	state.syncTreeCursorToActive()
}

func (state *explorerState) syncTreeCursorToActive() {
	if len(state.nodes) == 0 {
		state.treeCursor = 0
		return
	}
	if state.activeProject != "" && state.activeEnvironment != "" {
		targetFolder := normalizeFolderPath(state.activeFolder)
		for index, node := range state.nodes {
			if node.kind == treeNodeFolder &&
				node.project == state.activeProject &&
				node.environment == state.activeEnvironment &&
				node.folderPath == targetFolder {
				state.treeCursor = index
				return
			}
		}
		for index, node := range state.nodes {
			if node.kind == treeNodeEnvironment &&
				node.project == state.activeProject &&
				node.environment == state.activeEnvironment {
				state.treeCursor = index
				return
			}
		}
	}
	state.treeCursor = clampIndex(state.treeCursor, len(state.nodes))
}

func (state *explorerState) filteredSecrets() []client.SecretItem {
	query := strings.TrimSpace(state.filterInput.Value())
	if query == "" {
		return state.secrets
	}
	matched := make([]client.SecretItem, 0, len(state.secrets))
	for _, secret := range state.secrets {
		if fuzzyMatch(query, secret.Name) || fuzzyMatch(query, secret.Path) || fuzzyMatch(query, secret.Notes) {
			matched = append(matched, secret)
		}
	}
	return matched
}

func (state *explorerState) selectedSecret() (client.SecretItem, bool) {
	filtered := state.filteredSecrets()
	if len(filtered) == 0 {
		return client.SecretItem{}, false
	}
	index := clampIndex(state.secretCursor, len(filtered))
	return filtered[index], true
}

func (m *Model) loadProjectsCmd() tea.Cmd {
	source := m.dataSource
	return func() tea.Msg {
		if source == nil {
			return projectsLoadedMsg{}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		response, err := source.ListProjects(ctx)
		return projectsLoadedMsg{projects: response.Projects, err: err}
	}
}

func (m *Model) loadFoldersCmd(project, environment string) tea.Cmd {
	source := m.dataSource
	return func() tea.Msg {
		if source == nil || project == "" || environment == "" {
			return foldersLoadedMsg{project: project, environment: environment}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		response, err := source.ListFolders(ctx, project, environment, "/", true)
		return foldersLoadedMsg{
			project:     project,
			environment: environment,
			folders:     response.Folders,
			err:         err,
		}
	}
}

func (m *Model) loadSecretsCmd(project, environment, folderPath string) tea.Cmd {
	source := m.dataSource
	normalized := normalizeFolderPath(folderPath)
	return func() tea.Msg {
		if source == nil || project == "" || environment == "" {
			return secretsLoadedMsg{project: project, environment: environment, folderPath: normalized}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		// Always list with includeValues=false so secret values are never fetched until explicitly requested.
		response, err := source.ListSecrets(ctx, project, environment, normalized, false, false)
		return secretsLoadedMsg{
			project:     project,
			environment: environment,
			folderPath:  normalized,
			secrets:     response.Secrets,
			err:         err,
		}
	}
}

func (m *Model) fetchSecretCmd(project, environment, folderPath, name string, action secretFetchAction) tea.Cmd {
	source := m.dataSource
	normalized := normalizeFolderPath(folderPath)
	return func() tea.Msg {
		if source == nil {
			return secretFetchedMsg{project: project, environment: environment, folderPath: normalized, name: name, action: action}
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		item, err := source.GetSecret(ctx, project, environment, normalized, name, 0)
		return secretFetchedMsg{
			project:     project,
			environment: environment,
			folderPath:  normalized,
			name:        name,
			action:      action,
			item:        item,
			err:         err,
		}
	}
}

func (m *Model) handleProjectsLoaded(message projectsLoadedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		return m, nil
	}
	projects := slices.Clone(message.projects)
	slices.SortFunc(projects, func(left, right client.Project) int {
		return strings.Compare(left.Slug, right.Slug)
	})
	m.explorer.projects = projects

	if m.explorer.activeProject == "" && len(projects) > 0 {
		m.explorer.activeProject = projects[0].Slug
		environments := slices.Sorted(maps.Keys(projects[0].Environments))
		if len(environments) > 0 {
			m.explorer.activeEnvironment = environments[0]
			m.explorer.activeFolder = "/"
		}
	}
	m.explorer.rebuildTree()

	if m.explorer.activeProject != "" && m.explorer.activeEnvironment != "" {
		m.loading = true
		return m, tea.Batch(
			m.loadFoldersCmd(m.explorer.activeProject, m.explorer.activeEnvironment),
			m.loadSecretsCmd(m.explorer.activeProject, m.explorer.activeEnvironment, m.explorer.activeFolder),
		)
	}
	return m, nil
}

func (m *Model) handleFoldersLoaded(message foldersLoadedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		return m, nil
	}
	envKey := envCacheKey(message.project, message.environment)
	m.explorer.folderCache[envKey] = slices.Clone(message.folders)
	m.explorer.rebuildTree()
	return m, nil
}

func (m *Model) handleSecretsLoaded(message secretsLoadedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		return m, nil
	}
	if message.project != m.explorer.activeProject ||
		message.environment != m.explorer.activeEnvironment ||
		normalizeFolderPath(message.folderPath) != normalizeFolderPath(m.explorer.activeFolder) {
		return m, nil
	}
	secrets := slices.Clone(message.secrets)
	slices.SortFunc(secrets, func(left, right client.SecretItem) int {
		return strings.Compare(left.Name, right.Name)
	})
	m.explorer.secrets = secrets
	m.explorer.secretCursor = clampIndex(m.explorer.secretCursor, len(m.explorer.filteredSecrets()))
	return m, nil
}

func (m *Model) handleSecretFetched(message secretFetchedMsg) (tea.Model, tea.Cmd) {
	if !m.finishLoading(message.err) {
		return m, nil
	}
	rawBytes, err := message.item.RawBytes()
	if err != nil {
		m.lastError = err.Error()
		return m, nil
	}
	rawString := string(rawBytes)
	display := formatDisplaySecret(rawBytes)
	key := secretCacheKey(message.project, message.environment, message.folderPath, message.name)

	switch message.action {
	case secretActionReveal:
		m.explorer.revealed[key] = revealedSecret{
			raw:     rawString,
			display: display,
		}
		m.statusMessage = fmt.Sprintf("Revealed %s (v%d)", message.name, message.item.Version)
		return m, nil

	case secretActionCopy:
		return m, m.copyToClipboardCmd(fmt.Sprintf("Copied %s to clipboard", message.name), rawString)

	case secretActionEdit:
		if m.modal.kind == modalEditSecret && m.modal.secretName == message.name {
			m.modal.loading = false
			m.modal.inputs[0].SetValue(rawString)
			m.modal.inputs[0].CursorEnd()
			if message.item.Notes != "" {
				m.modal.inputs[1].SetValue(message.item.Notes)
				m.modal.inputs[1].CursorEnd()
			}
		}
		return m, nil
	}
	return m, nil
}

func (m *Model) handleExplorerFilterKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch keyMessage.Type {
	case tea.KeyEsc:
		m.explorer.filterActive = false
		m.explorer.filterInput.Blur()
		m.explorer.filterInput.SetValue("")
		m.explorer.secretCursor = 0
		return m, nil
	case tea.KeyEnter:
		m.explorer.filterActive = false
		m.explorer.filterInput.Blur()
		m.explorer.secretCursor = clampIndex(m.explorer.secretCursor, len(m.explorer.filteredSecrets()))
		return m, nil
	}
	m.explorer.filterInput.Update(keyMessage)
	m.explorer.secretCursor = clampIndex(m.explorer.secretCursor, len(m.explorer.filteredSecrets()))
	return m, nil
}

func (m *Model) handleExplorerKey(keyMessage tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := keyMessage.String()
	switch key {
	case "h", "left":
		m.explorer.focus = explorerPaneTree
		return m, nil
	case "l", "right":
		m.explorer.focus = explorerPaneSecrets
		return m, nil
	case "j", "down":
		return m.moveExplorerSelection(1)
	case "k", "up":
		return m.moveExplorerSelection(-1)
	case "enter":
		return m.handleExplorerEnter()
	case "/":
		m.explorer.filterActive = true
		m.explorer.focus = explorerPaneSecrets
		m.explorer.filterInput.Focus()
		return m, nil
	case "esc":
		if m.explorer.filterInput.Value() != "" {
			m.explorer.filterInput.SetValue("")
			m.explorer.secretCursor = 0
			m.statusMessage = "Cleared secret filter"
		}
		return m, nil
	case "r":
		return m.toggleRevealSelectedSecret()
	case "c":
		return m.copySelectedSecret()
	case "n":
		return m.openCreateSecretModal()
	case "e":
		return m.openEditSecretModal()
	case "f":
		return m.openCreateFolderModal()
	case "P":
		return m.openCreateProjectModal()
	case "v":
		return m.openVersionHistoryModal()
	case "d":
		return m.openDeleteSecretModal()
	}
	return m, nil
}

func (m *Model) moveExplorerSelection(delta int) (tea.Model, tea.Cmd) {
	if m.explorer.focus == explorerPaneTree {
		if len(m.explorer.nodes) == 0 {
			return m, nil
		}
		nextIndex := clampIndex(m.explorer.treeCursor+delta, len(m.explorer.nodes))
		if nextIndex == m.explorer.treeCursor {
			return m, nil
		}
		m.explorer.treeCursor = nextIndex
		return m.selectTreeNode(m.explorer.nodes[nextIndex])
	}

	filtered := m.explorer.filteredSecrets()
	if len(filtered) == 0 {
		return m, nil
	}
	m.explorer.secretCursor = clampIndex(m.explorer.secretCursor+delta, len(filtered))
	return m, nil
}

func (m *Model) selectTreeNode(node treeNode) (tea.Model, tea.Cmd) {
	switch node.kind {
	case treeNodeProject:
		m.explorer.activeProject = node.project
		return m, nil

	case treeNodeEnvironment:
		envChanged := m.explorer.activeProject != node.project || m.explorer.activeEnvironment != node.environment
		folderChanged := envChanged || m.explorer.activeFolder != "/"
		m.explorer.activeProject = node.project
		m.explorer.activeEnvironment = node.environment
		m.explorer.activeFolder = "/"
		if folderChanged {
			m.explorer.secretCursor = 0
			m.loading = true
			return m, tea.Batch(
				m.loadFoldersCmd(node.project, node.environment),
				m.loadSecretsCmd(node.project, node.environment, "/"),
			)
		}
		return m, nil

	case treeNodeFolder:
		envChanged := m.explorer.activeProject != node.project || m.explorer.activeEnvironment != node.environment
		folderChanged := envChanged || m.explorer.activeFolder != node.folderPath
		m.explorer.activeProject = node.project
		m.explorer.activeEnvironment = node.environment
		m.explorer.activeFolder = node.folderPath
		if folderChanged {
			m.explorer.secretCursor = 0
			m.loading = true
			if envChanged {
				return m, tea.Batch(
					m.loadFoldersCmd(node.project, node.environment),
					m.loadSecretsCmd(node.project, node.environment, node.folderPath),
				)
			}
			return m, m.loadSecretsCmd(node.project, node.environment, node.folderPath)
		}
		return m, nil
	}
	return m, nil
}

func (m *Model) handleExplorerEnter() (tea.Model, tea.Cmd) {
	if m.explorer.focus != explorerPaneTree || len(m.explorer.nodes) == 0 {
		return m, nil
	}
	node := m.explorer.nodes[clampIndex(m.explorer.treeCursor, len(m.explorer.nodes))]
	switch node.kind {
	case treeNodeProject:
		m.explorer.collapsedProjects[node.project] = !m.explorer.collapsedProjects[node.project]
		m.explorer.rebuildTree()
		return m, nil
	case treeNodeEnvironment:
		envKey := envCacheKey(node.project, node.environment)
		m.explorer.collapsedEnvs[envKey] = !m.explorer.collapsedEnvs[envKey]
		m.explorer.rebuildTree()
		return m, nil
	case treeNodeFolder:
		m.explorer.focus = explorerPaneSecrets
		return m, nil
	}
	return m, nil
}

func (m *Model) toggleRevealSelectedSecret() (tea.Model, tea.Cmd) {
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
	if _, alreadyRevealed := m.explorer.revealed[key]; alreadyRevealed {
		delete(m.explorer.revealed, key)
		m.statusMessage = fmt.Sprintf("Hidden %s", secret.Name)
		return m, nil
	}
	m.loading = true
	return m, m.fetchSecretCmd(m.explorer.activeProject, m.explorer.activeEnvironment, folderPath, secret.Name, secretActionReveal)
}

func (m *Model) copySelectedSecret() (tea.Model, tea.Cmd) {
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
	if cached, found := m.explorer.revealed[key]; found {
		return m, m.copyToClipboardCmd(fmt.Sprintf("Copied %s to clipboard", secret.Name), cached.raw)
	}
	m.loading = true
	return m, m.fetchSecretCmd(m.explorer.activeProject, m.explorer.activeEnvironment, folderPath, secret.Name, secretActionCopy)
}

func (m *Model) renderExplorer(width, height int) string {
	leftWidth := max(min(width/3, 36), 24)
	// Account for 2 border columns on each panel plus 1 space separator.
	rightWidth := max(width-leftWidth-5, 32)
	paneHeight := max(height, 10)

	leftStyle := m.styles.panel
	rightStyle := m.styles.panel
	if m.explorer.focus == explorerPaneTree {
		leftStyle = m.styles.panelFocused
	} else {
		rightStyle = m.styles.panelFocused
	}

	leftContent := m.renderExplorerTree(leftWidth-4, paneHeight-2)
	rightContent := m.renderExplorerSecrets(rightWidth-4, paneHeight-2)

	leftPanel := leftStyle.Width(leftWidth).Height(paneHeight).Render(leftContent)
	rightPanel := rightStyle.Width(rightWidth).Height(paneHeight).Render(rightContent)
	return lipgloss.JoinHorizontal(lipgloss.Top, leftPanel, " ", rightPanel)
}

func (m *Model) renderExplorerTree(innerWidth, innerHeight int) string {
	lines := []string{
		m.styles.panelTitle.Render("Projects & Folders"),
	}
	if len(m.explorer.nodes) == 0 {
		lines = append(lines, "", m.styles.muted.Render("No projects yet. Press P to create one."))
		return strings.Join(lines, "\n")
	}

	maxRows := max(innerHeight-2, 4)
	start, end := visibleWindow(m.explorer.treeCursor, len(m.explorer.nodes), maxRows)
	for index := start; index < end; index++ {
		node := m.explorer.nodes[index]
		indent := strings.Repeat("  ", node.depth)
		var lineText string
		switch node.kind {
		case treeNodeProject:
			marker := "▾ "
			if m.explorer.collapsedProjects[node.project] {
				marker = "▸ "
			}
			lineText = indent + marker + node.label
		case treeNodeEnvironment:
			marker := "▾ "
			if m.explorer.collapsedEnvs[envCacheKey(node.project, node.environment)] {
				marker = "▸ "
			}
			lineText = indent + marker + node.label
		case treeNodeFolder:
			countSuffix := ""
			if node.hasCount {
				countSuffix = fmt.Sprintf(" (%d)", node.secretCount)
			}
			lineText = indent + "📁 " + node.label + countSuffix
		}
		trimmed := truncateText(lineText, max(innerWidth, 12))
		if index == m.explorer.treeCursor {
			lines = append(lines, m.styles.rowSelected.Width(max(innerWidth, 12)).Render(trimmed))
		} else {
			lines = append(lines, m.styles.rowNormal.Render(trimmed))
		}
	}
	return strings.Join(lines, "\n")
}

func (m *Model) renderExplorerSecrets(innerWidth, innerHeight int) string {
	location := "Select a project & environment"
	if m.explorer.activeProject != "" && m.explorer.activeEnvironment != "" {
		location = fmt.Sprintf("%s / %s : %s", m.explorer.activeProject, m.explorer.activeEnvironment, normalizeFolderPath(m.explorer.activeFolder))
	}
	filtered := m.explorer.filteredSecrets()
	title := fmt.Sprintf("Secrets (%d)  %s", len(filtered), m.styles.accent.Render(location))

	lines := []string{m.styles.panelTitle.Render(truncateText(title, max(innerWidth, 20)))}

	if m.explorer.filterActive {
		lines = append(lines, m.styles.searchBar.Width(max(innerWidth-2, 16)).Render(m.explorer.filterInput.View()))
	} else if query := strings.TrimSpace(m.explorer.filterInput.Value()); query != "" {
		lines = append(lines, m.styles.accent.Render("Filter: "+query)+"  "+m.styles.muted.Render("(esc to clear)"))
	}

	nameWidth := max(min(innerWidth/4, 24), 12)
	versionWidth := 5
	sizeWidth := 7
	updatedWidth := 16
	valueWidth := max(innerWidth-nameWidth-versionWidth-sizeWidth-updatedWidth-6, 10)

	headerRow := fmt.Sprintf("%-*s %-*s %-*s %-*s %s",
		nameWidth, "Name",
		versionWidth, "Ver",
		sizeWidth, "Size",
		updatedWidth, "Updated",
		"Value",
	)
	lines = append(lines, m.styles.tableHeader.Render(truncateText(headerRow, max(innerWidth, 20))))

	if len(filtered) == 0 {
		emptyMessage := "No secrets in this folder. Press n to create one."
		if strings.TrimSpace(m.explorer.filterInput.Value()) != "" {
			emptyMessage = "No secrets match the current filter."
		}
		lines = append(lines, "", m.styles.muted.Render(emptyMessage))
		return strings.Join(lines, "\n")
	}

	maxRows := max(innerHeight-9, 4)
	cursor := clampIndex(m.explorer.secretCursor, len(filtered))
	start, end := visibleWindow(cursor, len(filtered), maxRows)

	for index := start; index < end; index++ {
		secret := filtered[index]
		folderPath := secret.Path
		if folderPath == "" {
			folderPath = m.explorer.activeFolder
		}
		cacheKey := secretCacheKey(m.explorer.activeProject, m.explorer.activeEnvironment, folderPath, secret.Name)
		revealed, isRevealed := m.explorer.revealed[cacheKey]

		valueText := maskedDisplay
		if isRevealed {
			valueText = revealed.display
		}

		prefix := fmt.Sprintf("%-*s v%-*d %-*s %-*s ",
			nameWidth, truncateText(secret.Name, nameWidth),
			versionWidth-1, secret.Version,
			sizeWidth, formatByteSize(secret.ByteLength),
			updatedWidth, formatTimestampShort(secret.UpdatedAt),
		)

		if index == cursor {
			fullRow := truncateText(prefix+truncateText(valueText, valueWidth), max(innerWidth, 20))
			lines = append(lines, m.styles.rowSelected.Width(max(innerWidth, 20)).Render(fullRow))
		} else {
			styledValue := m.styles.maskedValue.Render(truncateText(valueText, valueWidth))
			if isRevealed {
				styledValue = m.styles.revealedValue.Render(truncateText(valueText, valueWidth))
			}
			lines = append(lines, m.styles.rowNormal.Render(prefix)+styledValue)
		}
	}

	if selected, ok := m.explorer.selectedSecret(); ok {
		dividerWidth := max(min(innerWidth, 80), 20)
		shortHash := selected.SHA256
		if len(shortHash) > 16 {
			shortHash = shortHash[:16]
		}
		updatedBy := selected.UpdatedBy
		if updatedBy == "" {
			updatedBy = "-"
		}
		notes := selected.Notes
		if notes == "" {
			notes = "—"
		}
		lines = append(
			lines,
			"",
			m.styles.muted.Render(strings.Repeat("─", dividerWidth)),
			fmt.Sprintf("%s %s   %s %s   %s %s",
				m.styles.fieldLabel.Render("SHA256:"),
				m.styles.accent.Render(shortHash),
				m.styles.fieldLabel.Render("Version:"),
				m.styles.warnBadge.Render(fmt.Sprintf("v%d", selected.Version)),
				m.styles.fieldLabel.Render("By:"),
				m.styles.rowNormal.Render(updatedBy),
			),
			fmt.Sprintf("%s %s",
				m.styles.fieldLabel.Render("Notes: "),
				m.styles.rowNormal.Render(truncateText(notes, max(innerWidth-8, 12))),
			),
		)
	}
	return strings.Join(lines, "\n")
}

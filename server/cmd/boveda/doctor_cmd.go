// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/broker"
	"github.com/cafecito-games/boveda/server/internal/credstore"
	"github.com/cafecito-games/boveda/server/internal/releaseverify"
)

const (
	doctorSecuritySchemaVersion   = 1
	doctorSessionExpiryWarnWindow = 5 * time.Minute
	doctorOnlineRequestTimeout    = 10 * time.Second
	maxDoctorConfigFileBytes      = 4 << 20 // 4 MiB
	maxDoctorTokenFileBytes       = 64 << 10
)

var errDoctorRedirectBlocked = errors.New("redirects are disabled for doctor online checks")

type doctorCheckStatus string

const (
	doctorStatusPass    doctorCheckStatus = "pass"
	doctorStatusWarn    doctorCheckStatus = "warn"
	doctorStatusFail    doctorCheckStatus = "fail"
	doctorStatusUnknown doctorCheckStatus = "unknown"
	doctorStatusSkipped doctorCheckStatus = "skipped"
)

type doctorSummary struct {
	Total   int `json:"total"`
	Pass    int `json:"pass"`
	Warn    int `json:"warn"`
	Fail    int `json:"fail"`
	Unknown int `json:"unknown"`
	Skipped int `json:"skipped"`
}

type doctorCheckResult struct {
	ID          string            `json:"id"`
	Category    string            `json:"category"`
	Status      doctorCheckStatus `json:"status"`
	ReasonCode  string            `json:"reason_code"`
	Summary     string            `json:"summary"`
	Remediation string            `json:"remediation,omitempty"`
	Details     map[string]any    `json:"details,omitempty"`
}

type doctorSecurityReport struct {
	SchemaVersion int                 `json:"schema_version"`
	Mode          string              `json:"mode"`
	Strict        bool                `json:"strict"`
	CheckedAt     time.Time           `json:"checked_at"`
	Overall       doctorCheckStatus   `json:"overall"`
	Summary       doctorSummary       `json:"summary"`
	Checks        []doctorCheckResult `json:"checks"`
}

type doctorSecurityOptions struct {
	online           bool
	strict           bool
	expectedListener string
	brokerGroup      string
	receiptPath      string
	agentConfigPath  string
}

type doctorCheckDefinition struct {
	ID       string
	Category string
	Run      func(ctx context.Context, state *doctorEvalState) doctorCheckResult
}

func doctorSecurityCheckRegistry() []doctorCheckDefinition {
	return []doctorCheckDefinition{
		{
			ID:       "storage.vault_backend",
			Category: "storage",
			Run:      checkDoctorVaultBackend,
		},
		{
			ID:       "storage.legacy_plaintext",
			Category: "storage",
			Run:      checkDoctorLegacyPlaintext,
		},
		{
			ID:       "storage.local_files",
			Category: "storage",
			Run:      checkDoctorLocalFiles,
		},
		{
			ID:       "broker.sink",
			Category: "broker",
			Run:      checkDoctorBrokerSink,
		},
		{
			ID:       "network.endpoint_transport",
			Category: "network",
			Run:      checkDoctorEndpointTransport,
		},
		{
			ID:       "auth.credential_overrides",
			Category: "auth",
			Run:      checkDoctorCredentialOverrides,
		},
		{
			ID:       "auth.session_expiry",
			Category: "auth",
			Run:      checkDoctorSessionExpiry,
		},
		{
			ID:       "binary.provenance",
			Category: "provenance",
			Run:      checkDoctorBinaryProvenance,
		},
		{
			ID:       "online.whoami",
			Category: "online",
			Run:      checkDoctorOnlineWhoAmI,
		},
		{
			ID:       "online.policy_scope",
			Category: "online",
			Run:      checkDoctorOnlinePolicyScope,
		},
	}
}

func (app *cliApp) newDoctorCommand() *cobra.Command {
	doctorCmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run read-only local and optional online diagnostic checks",
		Long: "Run read-only diagnostic checks for Boveda CLI configuration, credential storage,\n" +
			"token broker sinks, installation provenance, and active identity posture.",
	}

	doctorCmd.AddCommand(app.newDoctorSecurityCommand())
	return doctorCmd
}

func (app *cliApp) newDoctorSecurityCommand() *cobra.Command {
	var opts doctorSecurityOptions

	cmd := &cobra.Command{
		Use:   "security",
		Short: "Run read-only security checks on local credential storage, broker sinks, provenance, and active session",
		Long: "Inspect local Boveda CLI security posture without modifying files, prompting for\n" +
			"keyring unlock, performing login/renewal, or emitting raw credentials or paths.\n\n" +
			"Offline mode is the default and makes zero network requests.\n" +
			"Pass --online to perform at most one read-only GET /v1/auth/whoami check using an\n" +
			"existing unexpired session token or token file without refresh or redirects.\n\n" +
			"Exit codes:\n" +
			"  0  No failures (warnings or offline unknowns allowed unless --strict is set)\n" +
			"  1  One or more failed checks, an incomplete requested --online check, or\n" +
			"     any warning/unknown when --strict is set\n" +
			"  2  Invalid CLI usage or flag combination",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateDoctorSecurityFlags(cmd, &opts); err != nil {
				return err
			}
			return app.runDoctorSecurity(cmd, opts)
		},
	}

	flags := cmd.Flags()
	flags.BoolVar(&opts.online, "online", false, "Call GET /v1/auth/whoami once using an existing unexpired session or token file without refresh or redirects")
	flags.BoolVar(&opts.strict, "strict", false, "Fail (exit 1) on warnings and unknowns in addition to failures")
	flags.StringVar(&opts.expectedListener, "expected-listener", "", "Expected Boveda listener for --online verification (workload or admin)")
	flags.StringVar(&opts.brokerGroup, "broker-group", "", "Expected operator-managed group name or numeric GID allowed read-only access to a broker token sink")
	flags.StringVar(&opts.receiptPath, "receipt", "", "Optional path to an independently verified installation receipt JSON file")
	flags.StringVar(&opts.agentConfigPath, "agent-config", "", "Optional path to agent.yaml to inspect its configured broker sink and endpoint without starting the daemon")

	app.annotateCommandSecurity(cmd, CommandSecurityMetadata{
		MutatesState:         false,
		EmitsCredentials:     false,
		RequiresAdmin:        false,
		SupportsSecureOutput: false,
		Risk:                 SecurityRiskLow,
		Effects:              []SecurityEffect{EffectMetadataRead},
		Conflicts: []SecurityModeConflict{
			{
				Reason: "--expected-listener requires --online",
				AllOf:  []SecurityFlagPredicate{flagPresent("expected-listener", true), flagBool("online", false)},
			},
		},
	})
	return cmd
}

func validateDoctorSecurityFlags(cmd *cobra.Command, opts *doctorSecurityOptions) error {
	flags := cmd.Flags()
	opts.expectedListener = strings.ToLower(strings.TrimSpace(opts.expectedListener))
	opts.brokerGroup = strings.TrimSpace(opts.brokerGroup)
	opts.receiptPath = strings.TrimSpace(opts.receiptPath)
	opts.agentConfigPath = strings.TrimSpace(opts.agentConfigPath)

	if flags.Changed("expected-listener") && opts.expectedListener == "" {
		return usageError("invalid --expected-listener: expected workload or admin")
	}
	if opts.expectedListener != "" {
		if opts.expectedListener != client.ListenerWorkload && opts.expectedListener != client.ListenerAdmin {
			return usageError("invalid --expected-listener: expected workload or admin")
		}
		if !opts.online {
			return usageError("--expected-listener requires --online")
		}
	}
	if flags.Changed("broker-group") && opts.brokerGroup == "" {
		return usageError("--broker-group cannot be empty")
	}
	if flags.Changed("receipt") && opts.receiptPath == "" {
		return usageError("--receipt cannot be empty")
	}
	if flags.Changed("agent-config") && opts.agentConfigPath == "" {
		return usageError("--agent-config cannot be empty")
	}
	return nil
}

type doctorEvalState struct {
	app  *cliApp
	now  time.Time
	opts doctorSecurityOptions

	configDir        string
	profilesPath     string
	tokenCachePath   string
	userConfigPath   string
	vaultFilePath    string
	configPathErr    bool
	profilesExists   bool
	profilesErrCode  string
	profilesStore    profileStore
	tokenCacheExists bool
	tokenCacheErr    string
	tokenCache       tokenCacheStore
	userConfigExists bool
	userConfigErr    string

	selectedProfileName     string
	selectedProfile         *clientProfile
	explicitProfileMissing  bool
	resolvedURL             string
	resolvedURLSource       string
	resolvedTokenFile       string
	resolvedTokenFileSource string

	agentConfigSinkPath  string
	agentConfigServerURL string
	agentConfigErrCode   string

	vaultProbeExecuted bool
	vaultProbeReport   credstore.MetadataProbeReport
	vaultProbeModeErr  bool

	onlineResult     *client.WhoAmIResponse
	onlineIncomplete bool
}

type doctorAgentConfigFragment struct {
	ServerURL string `yaml:"server_url"`
	SinkPath  string `yaml:"sink_path"`
}

func (app *cliApp) currentTime() time.Time {
	if app.nowFunc != nil {
		return app.nowFunc().UTC()
	}
	return time.Now().UTC()
}

func (app *cliApp) resolveExecutablePath() (string, error) {
	if app.executablePathFunc != nil {
		return app.executablePathFunc()
	}
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, evalErr := filepath.EvalSymlinks(exePath); evalErr == nil {
		return resolved, nil
	}
	return exePath, nil
}

func (app *cliApp) inspectSinkFilesystem(sinkPath string) (broker.SinkFilesystemInfo, error) {
	if app.inspectSinkFSFunc != nil {
		return app.inspectSinkFSFunc(sinkPath)
	}
	return broker.InspectSinkFilesystem(sinkPath)
}

func (app *cliApp) runDoctorSecurity(cmd *cobra.Command, opts doctorSecurityOptions) error {
	now := app.currentTime()
	state := app.buildDoctorEvalState(now, opts)

	registry := doctorSecurityCheckRegistry()
	results := make([]doctorCheckResult, 0, len(registry))
	for _, def := range registry {
		res := def.Run(cmd.Context(), state)
		res.ID = def.ID
		res.Category = def.Category
		results = append(results, res)
	}

	modeLabel := "offline"
	if opts.online {
		modeLabel = "online"
	}
	report := buildDoctorSecurityReport(modeLabel, opts.strict, now, results)

	if app.jsonOutput {
		if err := app.writeJSON(cmd, report); err != nil {
			return err
		}
	} else {
		if err := writeDoctorSecurityText(cmd.OutOrStdout(), report); err != nil {
			return runtimeError(err)
		}
	}

	if exitCode := doctorExitCode(report, state.onlineIncomplete); exitCode != exitCodeOK {
		return &cliError{
			exitCode: exitCode,
			silent:   true,
		}
	}
	return nil
}

func buildDoctorSecurityReport(mode string, strict bool, checkedAt time.Time, checks []doctorCheckResult) doctorSecurityReport {
	summary := doctorSummary{
		Total: len(checks),
	}
	for _, check := range checks {
		switch check.Status {
		case doctorStatusPass:
			summary.Pass++
		case doctorStatusWarn:
			summary.Warn++
		case doctorStatusFail:
			summary.Fail++
		case doctorStatusUnknown:
			summary.Unknown++
		case doctorStatusSkipped:
			summary.Skipped++
		}
	}

	overall := doctorStatusUnknown
	switch {
	case summary.Fail > 0:
		overall = doctorStatusFail
	case summary.Warn > 0:
		overall = doctorStatusWarn
	case summary.Unknown > 0:
		overall = doctorStatusUnknown
	case summary.Pass > 0:
		overall = doctorStatusPass
	}

	return doctorSecurityReport{
		SchemaVersion: doctorSecuritySchemaVersion,
		Mode:          mode,
		Strict:        strict,
		CheckedAt:     checkedAt.UTC(),
		Overall:       overall,
		Summary:       summary,
		Checks:        checks,
	}
}

func doctorExitCode(report doctorSecurityReport, onlineIncomplete bool) int {
	if report.Summary.Fail > 0 || onlineIncomplete {
		return exitCodeFailure
	}
	if report.Strict && (report.Summary.Warn > 0 || report.Summary.Unknown > 0) {
		return exitCodeFailure
	}
	return exitCodeOK
}

func writeDoctorSecurityText(output io.Writer, report doctorSecurityReport) error {
	if _, err := fmt.Fprintf(output, "Boveda Security Doctor (%s, strict=%t)\n", report.Mode, report.Strict); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(
		output,
		"Overall: %s (pass=%d warn=%d fail=%d unknown=%d skipped=%d total=%d)\n",
		strings.ToUpper(string(report.Overall)),
		report.Summary.Pass,
		report.Summary.Warn,
		report.Summary.Fail,
		report.Summary.Unknown,
		report.Summary.Skipped,
		report.Summary.Total,
	); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(output, "Checked At: %s\n\n", report.CheckedAt.UTC().Format(time.RFC3339)); err != nil {
		return err
	}

	writer := newTabWriter(output)
	if _, err := fmt.Fprintln(writer, "STATUS\tCHECK\tREASON\tSUMMARY"); err != nil {
		return err
	}
	for _, check := range report.Checks {
		if _, err := fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", check.Status, check.ID, check.ReasonCode, check.Summary); err != nil {
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		return err
	}

	var remediations []doctorCheckResult
	for _, check := range report.Checks {
		if strings.TrimSpace(check.Remediation) != "" {
			remediations = append(remediations, check)
		}
	}
	if len(remediations) > 0 {
		if _, err := fmt.Fprintln(output, "\nRemediation:"); err != nil {
			return err
		}
		for _, check := range remediations {
			if _, err := fmt.Fprintf(output, "  - [%s] %s\n", check.ID, check.Remediation); err != nil {
				return err
			}
		}
	}
	return nil
}

func (app *cliApp) buildDoctorEvalState(now time.Time, opts doctorSecurityOptions) *doctorEvalState {
	state := &doctorEvalState{
		app:           app,
		now:           now,
		opts:          opts,
		profilesStore: profileStore{Profiles: make(map[string]clientProfile)},
		tokenCache:    emptyTokenCacheStore(),
	}

	if profilesPath, err := userConfigPath("profiles.json"); err == nil {
		state.profilesPath = profilesPath
		state.configDir = filepath.Dir(profilesPath)
		state.tokenCachePath = filepath.Join(state.configDir, tokenCacheFilename)
		state.userConfigPath = filepath.Join(state.configDir, "config.yaml")
		state.vaultFilePath = filepath.Join(state.configDir, credstore.DefaultFileName)
	} else {
		state.configPathErr = true
	}

	// Read profiles.json safely without following symlinks.
	if state.profilesPath != "" {
		data, exists, reason := readDoctorRegularFileNoFollow(state.profilesPath, maxDoctorConfigFileBytes)
		state.profilesExists = exists
		if reason != "" && reason != "path_absent" {
			state.profilesErrCode = reason
		} else if exists {
			var parsed profileStore
			if err := json.Unmarshal(data, &parsed); err != nil {
				state.profilesErrCode = "profiles_store_malformed"
			} else {
				if parsed.Profiles == nil {
					parsed.Profiles = make(map[string]clientProfile)
				}
				state.profilesStore = parsed
			}
		}
	}

	// Read token-cache.json safely without following symlinks.
	if state.tokenCachePath != "" {
		data, exists, reason := readDoctorRegularFileNoFollow(state.tokenCachePath, maxDoctorConfigFileBytes)
		state.tokenCacheExists = exists
		if reason != "" && reason != "path_absent" {
			state.tokenCacheErr = reason
		} else if exists {
			var parsed tokenCacheStore
			if err := json.Unmarshal(data, &parsed); err != nil {
				state.tokenCacheErr = "token_cache_malformed"
			} else if parsed.Version != 0 && parsed.Version != tokenCacheVersion {
				state.tokenCacheErr = "token_cache_malformed"
			} else {
				parsed.Version = tokenCacheVersion
				if parsed.Entries == nil {
					parsed.Entries = make(map[string]cachedTokenEntry)
				}
				state.tokenCache = parsed
			}
		}
	}

	// Validate config.yaml safely without following symlinks.
	if state.userConfigPath != "" {
		data, exists, reason := readDoctorRegularFileNoFollow(state.userConfigPath, maxDoctorConfigFileBytes)
		state.userConfigExists = exists
		if reason != "" && reason != "path_absent" {
			state.userConfigErr = reason
		} else if exists {
			decoder := yaml.NewDecoder(bytes.NewReader(data))
			decoder.KnownFields(true)
			var parsed userConfig
			if err := decoder.Decode(&parsed); err != nil && !errors.Is(err, io.EOF) {
				state.userConfigErr = "cli_config_malformed"
			} else if err == nil {
				if extraErr := decoder.Decode(new(any)); !errors.Is(extraErr, io.EOF) {
					state.userConfigErr = "cli_config_malformed"
				}
			}
		}
	}

	// Optionally inspect --agent-config without following symlinks or invoking broker startup.
	if opts.agentConfigPath != "" {
		data, exists, reason := readDoctorRegularFileNoFollow(opts.agentConfigPath, maxDoctorConfigFileBytes)
		switch {
		case !exists:
			state.agentConfigErrCode = "agent_config_missing"
		case reason != "":
			state.agentConfigErrCode = "agent_config_" + reason
		default:
			var fragment doctorAgentConfigFragment
			if err := yaml.Unmarshal(data, &fragment); err != nil {
				state.agentConfigErrCode = "agent_config_malformed"
			} else {
				state.agentConfigSinkPath = strings.TrimSpace(fragment.SinkPath)
				state.agentConfigServerURL = strings.TrimSpace(fragment.ServerURL)
				if state.agentConfigSinkPath == "" {
					state.agentConfigErrCode = "agent_config_missing_sink_path"
				}
			}
		}
	}

	// Resolve selected profile using the same precedence as root.go (--profile > BOVEDA_PROFILE > default_profile).
	profileName := strings.TrimSpace(app.profile)
	explicitProfile := app.profileChanged
	if !explicitProfile {
		if envProfile := strings.TrimSpace(os.Getenv(envBovedaProfile)); envProfile != "" {
			profileName = envProfile
			explicitProfile = true
		}
	}
	if state.profilesErrCode == "" {
		if profileName == "" {
			profileName = strings.TrimSpace(state.profilesStore.DefaultProfile)
		}
		if profileName != "" {
			if found, exists := state.profilesStore.Profiles[profileName]; exists {
				copied := found
				state.selectedProfileName = profileName
				state.selectedProfile = &copied
			} else if explicitProfile {
				state.selectedProfileName = profileName
				state.explicitProfileMissing = true
			}
		}
	} else if explicitProfile {
		state.selectedProfileName = profileName
	}

	// Resolve URL using root.go precedence: --url > BOVEDA_URL > selected profile > default.
	switch {
	case app.urlChanged && strings.TrimSpace(app.url) != "":
		state.resolvedURL = strings.TrimSpace(app.url)
		state.resolvedURLSource = "flag"
	case strings.TrimSpace(os.Getenv(envBovedaURL)) != "":
		state.resolvedURL = strings.TrimSpace(os.Getenv(envBovedaURL))
		state.resolvedURLSource = "env"
	case state.selectedProfile != nil && strings.TrimSpace(state.selectedProfile.URL) != "":
		state.resolvedURL = strings.TrimSpace(state.selectedProfile.URL)
		state.resolvedURLSource = "profile"
	default:
		state.resolvedURL = defaultServerURL
		state.resolvedURLSource = "default"
	}

	// Resolve token file using root.go precedence: --token-file > BOVEDA_TOKEN_FILE > selected profile.
	switch {
	case app.tokenFileChanged && strings.TrimSpace(app.tokenFile) != "":
		state.resolvedTokenFile = strings.TrimSpace(app.tokenFile)
		state.resolvedTokenFileSource = "flag"
	case strings.TrimSpace(os.Getenv(envBovedaTokenFile)) != "":
		state.resolvedTokenFile = strings.TrimSpace(os.Getenv(envBovedaTokenFile))
		state.resolvedTokenFileSource = "env"
	case state.selectedProfile != nil && strings.TrimSpace(state.selectedProfile.TokenFile) != "":
		state.resolvedTokenFile = strings.TrimSpace(state.selectedProfile.TokenFile)
		state.resolvedTokenFileSource = "profile"
	}

	return state
}

func (state *doctorEvalState) ensureVaultProbe(ctx context.Context) (credstore.MetadataProbeReport, string, bool) {
	modeRaw := ""
	modeSource := "default"
	if envMode := strings.TrimSpace(os.Getenv(envBovedaVaultBackend)); envMode != "" {
		modeRaw = envMode
		modeSource = "env"
	} else if state.profilesErrCode == "" && strings.TrimSpace(state.profilesStore.VaultBackend) != "" {
		modeRaw = strings.TrimSpace(state.profilesStore.VaultBackend)
		modeSource = "profiles_store"
	}

	if state.vaultProbeExecuted {
		return state.vaultProbeReport, modeSource, state.vaultProbeModeErr
	}
	state.vaultProbeExecuted = true

	if state.app.credManager != nil {
		state.vaultProbeReport = state.app.credManager.ProbeMetadata(ctx)
		return state.vaultProbeReport, "override", false
	}

	mode, err := credstore.ParseMode(modeRaw)
	if err != nil {
		state.vaultProbeModeErr = true
		return credstore.MetadataProbeReport{}, modeSource, true
	}

	// Explicitly disable interactive stdin/prompt so metadata probing can never prompt.
	manager, err := credstore.NewManager(credstore.Options{
		Mode:               mode,
		FilePath:           state.vaultFilePath,
		Passphrase:         os.Getenv(envBovedaVaultPassphrase),
		PassphraseFilePath: strings.TrimSpace(os.Getenv(envBovedaVaultPassphraseFile)),
		KeyFilePath:        strings.TrimSpace(os.Getenv(envBovedaVaultKeyFile)),
		Stdin:              nil,
		Stderr:             io.Discard,
		Prompt:             nil,
	})
	if err != nil {
		state.vaultProbeModeErr = true
		return credstore.MetadataProbeReport{}, modeSource, true
	}

	state.vaultProbeReport = manager.ProbeMetadata(ctx)
	return state.vaultProbeReport, modeSource, false
}

// 1. storage.vault_backend
func checkDoctorVaultBackend(ctx context.Context, state *doctorEvalState) doctorCheckResult {
	probeReport, modeSource, modeErr := state.ensureVaultProbe(ctx)
	if modeErr {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "vault_mode_invalid",
			Summary:     "Configured credential vault backend mode is invalid.",
			Remediation: "Set BOVEDA_VAULT_BACKEND or profiles.json vault_backend to auto, keyring, or file.",
			Details: map[string]any{
				"mode_source": modeSource,
			},
		}
	}

	details := map[string]any{
		"mode":              string(probeReport.Mode),
		"mode_source":       modeSource,
		"os_keyring_state":  string(probeReport.OSKeyringState),
		"file_vault_exists": probeReport.FileVaultExists,
	}
	if probeReport.ActiveBackend != "" {
		details["active_backend"] = string(probeReport.ActiveBackend)
	}

	byName := make(map[credstore.BackendName]credstore.BackendProbe, len(probeReport.Backends))
	for _, probe := range probeReport.Backends {
		byName[probe.Name] = probe
	}

	// If an encrypted vault file exists and is malformed or a symlink, always fail even when another backend is active.
	if fileProbe, ok := byName[credstore.BackendFile]; ok && fileProbe.State == credstore.ProbeStateMalformed {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  fileProbe.ReasonCode,
			Summary:     "Encrypted file credential vault is malformed, a symlink, or not a regular file.",
			Remediation: "Inspect and replace the encrypted vault file with a valid regular 0600 file before reusing file-backed credentials.",
			Details:     details,
		}
	}

	// Cross-check backend references declared in profiles.json when readable.
	var (
		refLocked      bool
		refUnknown     bool
		refUnavailable bool
		refInvalid     bool
	)
	if state.profilesErrCode == "" {
		names := make([]string, 0, len(state.profilesStore.Profiles))
		for name := range state.profilesStore.Profiles {
			names = append(names, name)
		}
		slices.Sort(names)

		for _, name := range names {
			profile := state.profilesStore.Profiles[name]
			for _, backendRaw := range []string{profile.ClientSecretBackend, profile.TokenBackend} {
				trimmed := strings.TrimSpace(backendRaw)
				if trimmed == "" {
					continue
				}
				parsedBackend, err := credstore.ParseBackendName(trimmed)
				if err != nil {
					refInvalid = true
					continue
				}
				probe, exists := byName[parsedBackend]
				if !exists {
					refUnavailable = true
					continue
				}
				switch probe.State {
				case credstore.ProbeStateMalformed:
					return doctorCheckResult{
						Status:      doctorStatusFail,
						ReasonCode:  probe.ReasonCode,
						Summary:     "A credential vault backend referenced by saved profiles is malformed or unsafe.",
						Remediation: "Repair or recreate the affected credential vault backend and re-enroll affected profiles.",
						Details:     details,
					}
				case credstore.ProbeStateLocked:
					refLocked = true
				case credstore.ProbeStateUnknown:
					refUnknown = true
				case credstore.ProbeStateUnavailable:
					refUnavailable = true
				}
			}
		}
	}

	if refInvalid {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "vault_backend_reference_invalid",
			Summary:     "One or more saved profiles reference an unknown credential vault backend.",
			Remediation: "Re-configure the affected profiles with 'boveda auth profile set' or 'boveda auth vault migrate'.",
			Details:     details,
		}
	}

	switch probeReport.ActiveState {
	case credstore.ProbeStateMalformed:
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  probeReport.ActiveReasonCode,
			Summary:     "Active credential vault backend storage is malformed or unsafe.",
			Remediation: "Inspect and repair the local credential vault before storing or reading credentials.",
			Details:     details,
		}
	case credstore.ProbeStateUnavailable:
		reasonCode := "vault_backend_unavailable"
		summary := "No configured credential vault backend is available."
		remediation := "Configure an available OS keyring or switch to the encrypted file vault with 'boveda auth vault set file'."
		if probeReport.Mode == credstore.ModeKeyring {
			reasonCode = "keyring_unavailable"
			summary = "Vault mode requires an OS keyring, but no OS keyring backend is available."
		}
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  reasonCode,
			Summary:     summary,
			Remediation: remediation,
			Details:     details,
		}
	case credstore.ProbeStateLocked:
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "vault_backend_locked",
			Summary:     "Active credential vault backend is locked; status could not be fully verified without prompting.",
			Remediation: "Unlock your OS keyring or provide BOVEDA_VAULT_KEY_FILE / BOVEDA_VAULT_PASSPHRASE_FILE for the encrypted file vault.",
			Details:     details,
		}
	case credstore.ProbeStateUnknown:
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "vault_probe_non_interactive",
			Summary:     "OS keyring lock state cannot be inspected non-interactively without risking an unlock prompt.",
			Remediation: "Verify keyring status interactively with 'boveda auth vault status' or configure an explicit vault mode.",
			Details:     details,
		}
	}

	if refUnavailable {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "vault_backend_unavailable",
			Summary:     "One or more saved profiles reference a credential vault backend that is unavailable on this host.",
			Remediation: "Migrate credentials to an available backend with 'boveda auth vault migrate --all' or re-enroll profiles.",
			Details:     details,
		}
	}
	if refLocked {
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "vault_backend_locked",
			Summary:     "A credential vault backend referenced by saved profiles is currently locked.",
			Remediation: "Unlock the referenced credential backend or configure its keyfile/passphrase file.",
			Details:     details,
		}
	}
	if refUnknown {
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "vault_probe_non_interactive",
			Summary:     "A credential vault backend referenced by saved profiles cannot be probed without prompting.",
			Remediation: "Run 'boveda auth vault status' interactively to confirm keyring readiness.",
			Details:     details,
		}
	}
	if state.profilesErrCode != "" && modeSource == "default" {
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "profiles_store_unreadable",
			Summary:     "Profile store could not be read to confirm configured vault backend settings.",
			Remediation: "Repair or replace the malformed or unsafe profiles store file.",
			Details:     details,
		}
	}

	return doctorCheckResult{
		Status:     doctorStatusPass,
		ReasonCode: "vault_backend_ready",
		Summary:    fmt.Sprintf("Active credential vault backend is ready (%s).", probeReport.ActiveBackend),
		Details:    details,
	}
}

// 2. storage.legacy_plaintext
func checkDoctorLegacyPlaintext(_ context.Context, state *doctorEvalState) doctorCheckResult {
	if state.configPathErr {
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "config_dir_unresolvable",
			Summary:     "Unable to resolve CLI config directory to inspect profile storage.",
			Remediation: "Set HOME or XDG_CONFIG_HOME to a private directory.",
		}
	}
	if state.profilesErrCode != "" {
		reasonCode := "profiles_store_malformed"
		summary := "Profile store could not be parsed as valid JSON."
		remediation := "Inspect and repair profiles.json (or restore from a clean configuration) before continuing."
		if state.profilesErrCode == "unsafe_symlink" || state.profilesErrCode == "unsafe_file_type" {
			reasonCode = "profiles_store_unsafe_path"
			summary = "Profile store is a symlink or non-regular file and was not followed."
			remediation = "Replace profiles.json with a regular 0600 file owned by the current user."
		}
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  reasonCode,
			Summary:     summary,
			Remediation: remediation,
		}
	}
	if !state.profilesExists {
		return doctorCheckResult{
			Status:     doctorStatusPass,
			ReasonCode: "no_profiles_configured",
			Summary:    "No saved profile store exists; no legacy plaintext credentials found.",
			Details: map[string]any{
				"profile_count":          0,
				"legacy_plaintext_count": 0,
			},
		}
	}

	vaultSummary := summarizeVaultProfiles(state.profilesStore)
	multiAuthCount := 0
	names := make([]string, 0, len(state.profilesStore.Profiles))
	for name := range state.profilesStore.Profiles {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		profile := state.profilesStore.Profiles[name]
		if len(profile.sanitized(name == state.profilesStore.DefaultProfile).storedAuthMethods()) > 1 {
			multiAuthCount++
		}
	}

	details := map[string]any{
		"profile_count":          vaultSummary.Total,
		"vault_backed_count":     vaultSummary.VaultBacked,
		"session_only_count":     vaultSummary.SessionOnly,
		"legacy_plaintext_count": vaultSummary.LegacyPlaintext,
		"multi_auth_count":       multiAuthCount,
	}

	if vaultSummary.LegacyPlaintext > 0 {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "legacy_plaintext_credentials",
			Summary:     fmt.Sprintf("Detected %d profile(s) storing legacy plaintext credentials in profiles.json.", vaultSummary.LegacyPlaintext),
			Remediation: "Run 'boveda auth vault migrate' to move plaintext client secrets and tokens into the credential vault.",
			Details:     details,
		}
	}

	if multiAuthCount > 0 {
		return doctorCheckResult{
			Status:      doctorStatusWarn,
			ReasonCode:  "profile_multiple_auth_methods",
			Summary:     fmt.Sprintf("Detected %d profile(s) with multiple stored authentication methods.", multiAuthCount),
			Remediation: "Re-run 'boveda auth profile set <name>' with a single authentication method to clear stale credentials.",
			Details:     details,
		}
	}

	return doctorCheckResult{
		Status:     doctorStatusPass,
		ReasonCode: "no_legacy_plaintext",
		Summary:    "No legacy plaintext credentials detected in saved profiles.",
		Details:    details,
	}
}

// 3. storage.local_files
func checkDoctorLocalFiles(_ context.Context, state *doctorEvalState) doctorCheckResult {
	type localTarget struct {
		role        string
		path        string
		requirement doctorPathRequirement
	}

	var targets []localTarget
	if !state.configPathErr && state.configDir != "" {
		targets = append(targets,
			localTarget{role: "config_dir", path: state.configDir, requirement: doctorPathPrivateDir},
			localTarget{role: "cli_config", path: state.userConfigPath, requirement: doctorPathConfigFile},
			localTarget{role: "profiles_store", path: state.profilesPath, requirement: doctorPathPrivateFile},
			localTarget{role: "token_cache", path: state.tokenCachePath, requirement: doctorPathPrivateFile},
			localTarget{role: "vault_file", path: state.vaultFilePath, requirement: doctorPathPrivateFile},
		)
	}
	if keyFile := strings.TrimSpace(os.Getenv(envBovedaVaultKeyFile)); keyFile != "" {
		targets = append(targets, localTarget{role: "vault_key_file", path: keyFile, requirement: doctorPathPrivateFile})
	}
	if passFile := strings.TrimSpace(os.Getenv(envBovedaVaultPassphraseFile)); passFile != "" {
		targets = append(targets, localTarget{role: "vault_passphrase_file", path: passFile, requirement: doctorPathPrivateFile})
	}

	if state.configPathErr && len(targets) == 0 {
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "config_dir_unresolvable",
			Summary:     "Unable to resolve local CLI config directory for ownership and permission checks.",
			Remediation: "Set HOME or XDG_CONFIG_HOME to a private owner-only directory.",
		}
	}

	checkedRoles := make([]string, 0, len(targets))
	var (
		failedRoles  []string
		warnRoles    []string
		unknownRoles []string
		failReason   string
		warnReason   string
		unknownCode  string
		aclChecked   bool
	)

	for _, target := range targets {
		inspection := inspectDoctorPath(target.path, target.requirement, "", nil)
		if !inspection.Exists {
			continue
		}
		checkedRoles = append(checkedRoles, target.role)
		if inspection.ACLChecked {
			aclChecked = true
		}
		switch inspection.Status {
		case doctorStatusFail:
			failedRoles = append(failedRoles, target.role)
			if failReason == "" {
				failReason = inspection.ReasonCode
			}
		case doctorStatusUnknown:
			unknownRoles = append(unknownRoles, target.role)
			if unknownCode == "" {
				unknownCode = inspection.ReasonCode
			}
		case doctorStatusWarn:
			warnRoles = append(warnRoles, target.role)
			if warnReason == "" {
				warnReason = inspection.ReasonCode
			}
		}
	}

	// Also surface malformed local stores (token-cache.json / config.yaml) if their permissions passed.
	if state.tokenCacheErr != "" && !slices.Contains(failedRoles, "token_cache") {
		failedRoles = append(failedRoles, "token_cache")
		if failReason == "" {
			failReason = state.tokenCacheErr
		}
	}
	if state.userConfigErr != "" && !slices.Contains(failedRoles, "cli_config") {
		failedRoles = append(failedRoles, "cli_config")
		if failReason == "" {
			failReason = state.userConfigErr
		}
	}

	details := map[string]any{
		"checked_targets": checkedRoles,
		"acl_checked":     aclChecked,
	}
	if len(failedRoles) > 0 {
		details["failed_targets"] = failedRoles
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  failReason,
			Summary:     fmt.Sprintf("Unsafe ownership, permissions, ACLs, symlink, or format detected on local CLI files (%s).", strings.Join(failedRoles, ", ")),
			Remediation: "Ensure the CLI config directory is 0700 and credential/cache/vault files are regular 0600 files owned by the current user with owner-only ACLs and valid contents.",
			Details:     details,
		}
	}
	if len(unknownRoles) > 0 {
		details["unknown_targets"] = unknownRoles
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  unknownCode,
			Summary:     fmt.Sprintf("Unable to verify ownership or platform ACLs on local CLI files (%s).", strings.Join(unknownRoles, ", ")),
			Remediation: "Run on a filesystem and platform supporting native ownership and ACL inspection.",
			Details:     details,
		}
	}
	if len(warnRoles) > 0 {
		details["warn_targets"] = warnRoles
		return doctorCheckResult{
			Status:      doctorStatusWarn,
			ReasonCode:  warnReason,
			Summary:     fmt.Sprintf("Local CLI config file is group- or world-readable (%s).", strings.Join(warnRoles, ", ")),
			Remediation: "Tighten CLI config file permissions to 0600.",
			Details:     details,
		}
	}
	if len(checkedRoles) == 0 {
		return doctorCheckResult{
			Status:     doctorStatusPass,
			ReasonCode: "no_local_files",
			Summary:    "No local CLI config, profile, cache, or vault files exist yet.",
			Details:    details,
		}
	}

	return doctorCheckResult{
		Status:     doctorStatusPass,
		ReasonCode: "local_files_secure",
		Summary:    "All present local CLI config, profile, cache, and vault files have safe ownership, permissions, and ACLs.",
		Details:    details,
	}
}

// 4. broker.sink
func checkDoctorBrokerSink(_ context.Context, state *doctorEvalState) doctorCheckResult {
	if state.opts.agentConfigPath != "" && state.agentConfigErrCode != "" {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  state.agentConfigErrCode,
			Summary:     "Configured agent.yaml file is missing, malformed, or unsafe (symlink/non-regular).",
			Remediation: "Provide a valid regular agent.yaml file with a configured sink_path.",
			Details: map[string]any{
				"source": "agent_config",
			},
		}
	}

	sinkPath := ""
	sinkSource := ""
	if state.agentConfigSinkPath != "" {
		sinkPath = state.agentConfigSinkPath
		sinkSource = "agent_config"
	} else if state.resolvedTokenFile != "" {
		sinkPath = state.resolvedTokenFile
		sinkSource = state.resolvedTokenFileSource
	}

	if sinkPath == "" {
		if state.opts.brokerGroup != "" {
			return doctorCheckResult{
				Status:      doctorStatusUnknown,
				ReasonCode:  "broker_sink_not_configured",
				Summary:     "A broker reader group was specified, but no token file or agent config sink is configured to inspect.",
				Remediation: "Pass --token-file, BOVEDA_TOKEN_FILE, a token-file profile, or --agent-config to inspect the broker sink.",
			}
		}
		return doctorCheckResult{
			Status:     doctorStatusSkipped,
			ReasonCode: "broker_sink_not_configured",
			Summary:    "No broker token sink or token file is configured.",
		}
	}

	details := map[string]any{
		"source":             sinkSource,
		"broker_group_set":   state.opts.brokerGroup != "",
		"storage_class":      string(broker.SinkStorageUnknown),
		"parent_acl_checked": false,
		"sink_acl_checked":   false,
	}

	absSinkPath, err := filepath.Abs(sinkPath)
	if err != nil {
		absSinkPath = filepath.Clean(sinkPath)
	}
	parentDir := filepath.Dir(absSinkPath)

	// Inspect parent directory first so we know its owner UID when validating service-account broker sinks.
	dirInspect := inspectDoctorPath(parentDir, doctorPathBrokerSinkDir, state.opts.brokerGroup, nil)
	details["parent_acl_checked"] = dirInspect.ACLChecked
	if !dirInspect.Exists {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "broker_sink_missing",
			Summary:     "Configured broker token sink parent directory does not exist.",
			Remediation: "Start boveda agent or create a private/group-scoped sink directory before using the token sink.",
			Details:     details,
		}
	}

	var dirOwnerUID *uint32
	if dirInspect.HasOwnerIDs {
		uidCopy := dirInspect.UID
		dirOwnerUID = &uidCopy
	}
	sinkInspect := inspectDoctorPath(absSinkPath, doctorPathBrokerSinkFile, state.opts.brokerGroup, dirOwnerUID)
	details["sink_acl_checked"] = sinkInspect.ACLChecked

	if !sinkInspect.Exists {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "broker_sink_missing",
			Summary:     "Configured broker token sink file does not exist.",
			Remediation: "Start boveda agent (or run 'boveda agent --once') to populate the token sink file.",
			Details:     details,
		}
	}

	if sinkInspect.Status == doctorStatusFail {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  mapBrokerSinkReason(sinkInspect.ReasonCode, false),
			Summary:     brokerSinkFailureSummary(sinkInspect.ReasonCode, false),
			Remediation: brokerSinkRemediation(sinkInspect.ReasonCode),
			Details:     details,
		}
	}
	if dirInspect.Status == doctorStatusFail {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  mapBrokerSinkReason(dirInspect.ReasonCode, true),
			Summary:     brokerSinkFailureSummary(dirInspect.ReasonCode, true),
			Remediation: brokerSinkRemediation(dirInspect.ReasonCode),
			Details:     details,
		}
	}

	// Inspect backing filesystem volatility without exposing raw sink or mount paths.
	fsInfo, fsErr := state.app.inspectSinkFilesystem(absSinkPath)
	if fsInfo.StorageClass != "" {
		details["storage_class"] = string(fsInfo.StorageClass)
	}
	if fsInfo.Filesystem != "" {
		details["filesystem"] = fsInfo.Filesystem
	}

	if sinkInspect.Status == doctorStatusUnknown || dirInspect.Status == doctorStatusUnknown {
		reasonCode := sinkInspect.ReasonCode
		if reasonCode == "" {
			reasonCode = dirInspect.ReasonCode
		}
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  reasonCode,
			Summary:     "Broker token sink permissions or platform ACLs could not be fully inspected.",
			Remediation: "Verify broker sink ownership and ACLs on a platform supporting native inspection.",
			Details:     details,
		}
	}

	if fsErr != nil || fsInfo.StorageClass == "" || fsInfo.StorageClass == broker.SinkStorageUnknown {
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "broker_sink_storage_unknown",
			Summary:     "Broker token sink permissions are valid, but backing filesystem volatility could not be confirmed.",
			Remediation: "Verify that the broker sink directory is mounted on volatile memory (tmpfs on Linux or a RAM disk on macOS).",
			Details:     details,
		}
	}

	if fsInfo.StorageClass == broker.SinkStoragePersistent {
		return doctorCheckResult{
			Status:      doctorStatusWarn,
			ReasonCode:  "broker_sink_persistent_storage",
			Summary:     "Broker token sink is stored on persistent disk rather than volatile memory.",
			Remediation: "Move sink_path onto a tmpfs mount (e.g. /run/boveda on Linux) or a RAM disk on macOS so short-lived tokens do not persist on disk.",
			Details:     details,
		}
	}

	return doctorCheckResult{
		Status:     doctorStatusPass,
		ReasonCode: "broker_sink_secure",
		Summary:    "Broker token sink is a regular volatile-backed file with safe ownership, permissions, and ACLs.",
		Details:    details,
	}
}

func mapBrokerSinkReason(raw string, isDir bool) string {
	switch raw {
	case "unsafe_symlink":
		if isDir {
			return "broker_sink_dir_symlink"
		}
		return "broker_sink_symlink"
	case "unsafe_file_type":
		if isDir {
			return "broker_sink_dir_non_directory"
		}
		return "broker_sink_non_regular"
	case "unsafe_acl":
		return "broker_sink_unsafe_acl"
	default:
		return raw
	}
}

func brokerSinkFailureSummary(reason string, isDir bool) string {
	target := "Broker token sink file"
	if isDir {
		target = "Broker token sink parent directory"
	}
	switch reason {
	case "unsafe_symlink":
		return target + " (or an ancestor path) is a symlink and was not followed."
	case "unsafe_file_type":
		return target + " has an unsafe file type."
	case "broker_group_unresolvable":
		return "Specified --broker-group could not be resolved on this host."
	case "broker_sink_world_accessible", "broker_sink_dir_unsafe_permissions":
		return target + " is accessible to other/world users."
	case "broker_sink_group_writable", "broker_sink_dir_group_writable":
		return target + " is group-writable or grants unsafe group permissions."
	case "broker_sink_unexpected_group_access", "broker_sink_dir_unexpected_group_access":
		return target + " allows group access without an expected --broker-group configured."
	case "broker_sink_wrong_group", "broker_sink_dir_wrong_group":
		return target + " group ownership does not match --broker-group."
	case "broker_sink_unsafe_owner", "broker_sink_dir_unsafe_owner":
		return target + " is not owned by the current user or expected broker service account."
	case "broker_sink_unsafe_acl", "unsafe_acl":
		return target + " ACL grants access to unauthorized principals or write access to readers."
	default:
		return target + " failed security inspection."
	}
}

func brokerSinkRemediation(reason string) string {
	switch reason {
	case "broker_sink_unexpected_group_access", "broker_sink_dir_unexpected_group_access":
		return "Tighten sink permissions to 0600 (dir 0700), or pass --broker-group <group> if using an operator-managed group-readable broker sink."
	case "broker_group_unresolvable":
		return "Pass an existing local group name or numeric GID to --broker-group."
	case "broker_sink_wrong_group", "broker_sink_dir_wrong_group":
		return "Align the broker sink and parent directory group ownership with the expected reader group (0640 file / 0750 directory)."
	default:
		return "Use a non-symlink regular token sink file with mode 0600 (or 0640 owned by the broker and expected reader group) inside a private 0700/0750 directory with minimal ACLs."
	}
}

// 5. network.endpoint_transport
func checkDoctorEndpointTransport(_ context.Context, state *doctorEvalState) doctorCheckResult {
	activeStatus, activeReason, activeScheme, activeLoopback := classifyEndpointTransport(state.resolvedURL)
	details := map[string]any{
		"url_source": state.resolvedURLSource,
		"scheme":     activeScheme,
		"loopback":   activeLoopback,
	}

	if activeStatus == doctorStatusFail {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  activeReason,
			Summary:     endpointFailureSummary(activeReason, false),
			Remediation: endpointRemediation(activeReason),
			Details:     details,
		}
	}

	// Check optional --agent-config server_url if provided.
	if state.agentConfigServerURL != "" {
		agentStatus, agentReason, _, _ := classifyEndpointTransport(state.agentConfigServerURL)
		if agentStatus == doctorStatusFail {
			details["agent_config_endpoint_issue"] = agentReason
			return doctorCheckResult{
				Status:      doctorStatusFail,
				ReasonCode:  agentReason,
				Summary:     endpointFailureSummary(agentReason, true),
				Remediation: endpointRemediation(agentReason),
				Details:     details,
			}
		}
	}

	// Also inspect saved profile URLs for non-loopback HTTP or embedded credentials.
	if state.profilesErrCode == "" {
		names := make([]string, 0, len(state.profilesStore.Profiles))
		for name := range state.profilesStore.Profiles {
			names = append(names, name)
		}
		slices.Sort(names)

		unsafeProfileCount := 0
		var profileFailReason string
		for _, name := range names {
			rawURL := strings.TrimSpace(state.profilesStore.Profiles[name].URL)
			if rawURL == "" {
				continue
			}
			status, reason, _, _ := classifyEndpointTransport(rawURL)
			if status == doctorStatusFail {
				unsafeProfileCount++
				if profileFailReason == "" {
					profileFailReason = reason
				}
			}
		}
		if unsafeProfileCount > 0 {
			details["unsafe_profile_url_count"] = unsafeProfileCount
			return doctorCheckResult{
				Status:      doctorStatusFail,
				ReasonCode:  profileFailReason,
				Summary:     fmt.Sprintf("Detected %d saved profile(s) with insecure endpoint transport or embedded URL credentials.", unsafeProfileCount),
				Remediation: endpointRemediation(profileFailReason),
				Details:     details,
			}
		}
	}

	return doctorCheckResult{
		Status:     doctorStatusPass,
		ReasonCode: activeReason,
		Summary:    endpointPassSummary(activeReason),
		Details:    details,
	}
}

func classifyEndpointTransport(rawURL string) (doctorCheckStatus, string, string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed == nil || parsed.Host == "" {
		return doctorStatusFail, "endpoint_url_invalid", "", false
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme != "http" && scheme != "https" {
		return doctorStatusFail, "endpoint_url_invalid", scheme, false
	}
	if parsed.User != nil {
		return doctorStatusFail, "endpoint_url_contains_credentials", scheme, isLoopbackHost(parsed.Hostname())
	}
	loopback := isLoopbackHost(parsed.Hostname())
	if scheme == "http" && !loopback {
		return doctorStatusFail, "endpoint_nonloopback_http", scheme, false
	}
	if scheme == "https" {
		return doctorStatusPass, "endpoint_https", scheme, loopback
	}
	return doctorStatusPass, "endpoint_loopback_http", scheme, true
}

func isLoopbackHost(hostname string) bool {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(hostname), "."))
	if trimmed == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.IsLoopback()
	}
	return false
}

func endpointFailureSummary(reason string, fromAgentConfig bool) string {
	prefix := "Active endpoint URL"
	if fromAgentConfig {
		prefix = "Configured agent.yaml server_url"
	}
	switch reason {
	case "endpoint_nonloopback_http":
		return prefix + " uses plaintext HTTP to a non-loopback host."
	case "endpoint_url_contains_credentials":
		return prefix + " embeds credentials in the URL."
	default:
		return prefix + " is not a valid HTTP/HTTPS endpoint."
	}
}

func endpointPassSummary(reason string) string {
	if reason == "endpoint_https" {
		return "Active endpoint uses HTTPS transport."
	}
	return "Active endpoint uses loopback HTTP transport."
}

func endpointRemediation(reason string) string {
	switch reason {
	case "endpoint_nonloopback_http":
		return "Use an https:// URL for non-loopback Boveda endpoints, or tunnel the Admin Listener over loopback/Tailscale."
	case "endpoint_url_contains_credentials":
		return "Remove embedded userinfo credentials from the endpoint URL and authenticate via a vaulted profile or broker token file."
	default:
		return "Configure a valid https:// (or loopback http://) Boveda server URL."
	}
}

// 6. auth.credential_overrides
func checkDoctorCredentialOverrides(_ context.Context, state *doctorEvalState) doctorCheckResult {
	failSources := make([]string, 0)
	warnSources := make([]string, 0)

	if state.app.tokenChanged && strings.TrimSpace(state.app.token) != "" {
		failSources = append(failSources, "flag:--token")
	}

	sensitiveEnvVars := []string{
		envBovedaToken,
		envBovedaClientSecret,
		envBovedaOIDCJWT,
		envBovedaKEK,
		envBootstrapAdminToken,
		envBovedaVaultPassphrase,
	}
	for _, envName := range sensitiveEnvVars {
		if strings.TrimSpace(os.Getenv(envName)) != "" {
			warnSources = append(warnSources, "env:"+envName)
		}
	}

	envClientID := strings.TrimSpace(os.Getenv(envBovedaClientID))
	envClientSecret := strings.TrimSpace(os.Getenv(envBovedaClientSecret))
	if envClientID != "" && envClientSecret == "" {
		warnSources = append(warnSources, "env:"+envBovedaClientID)
	}

	details := map[string]any{
		"exposed_flag_overrides": failSources,
		"ambient_env_overrides":  warnSources,
	}

	if len(failSources) > 0 {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "exposed_cli_token",
			Summary:     "Raw bearer token supplied via --token CLI flag (exposed in process arguments and shell history).",
			Remediation: "Avoid --token on the command line; use a rotating --token-file broker sink or a vaulted profile instead.",
			Details:     details,
		}
	}

	if len(warnSources) > 0 {
		return doctorCheckResult{
			Status:      doctorStatusWarn,
			ReasonCode:  "ambient_credential_override",
			Summary:     fmt.Sprintf("Ambient credential environment variable(s) set (%s).", strings.Join(warnSources, ", ")),
			Remediation: "Prefer a rotating token file (BOVEDA_TOKEN_FILE) or vaulted profile instead of raw secrets in environment variables.",
			Details:     details,
		}
	}

	return doctorCheckResult{
		Status:     doctorStatusPass,
		ReasonCode: "no_exposed_credential_overrides",
		Summary:    "No exposed CLI token flags or ambient secret environment overrides detected.",
		Details:    details,
	}
}

// 7. auth.session_expiry
func checkDoctorSessionExpiry(_ context.Context, state *doctorEvalState) doctorCheckResult {
	details := map[string]any{
		"warn_threshold_seconds": int(doctorSessionExpiryWarnWindow.Seconds()),
	}

	if state.explicitProfileMissing {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "profile_not_found",
			Summary:     "Explicitly selected profile does not exist in profiles.json.",
			Remediation: "Select an existing profile with --profile / BOVEDA_PROFILE or list profiles with 'boveda auth profile list'.",
			Details:     details,
		}
	}

	evaluateTokenFile := func(path string) doctorCheckResult {
		details["source"] = "token_file"
		data, exists, reason := readDoctorRegularFileNoFollow(path, maxDoctorTokenFileBytes)
		if !exists {
			return doctorCheckResult{
				Status:      doctorStatusFail,
				ReasonCode:  "token_file_missing",
				Summary:     "Configured token file does not exist.",
				Remediation: "Ensure boveda agent is running or point --token-file / BOVEDA_TOKEN_FILE to an active token sink.",
				Details:     details,
			}
		}
		if reason != "" {
			return doctorCheckResult{
				Status:      doctorStatusFail,
				ReasonCode:  "token_file_unsafe_path",
				Summary:     "Configured token file is a symlink, non-regular file, or unreadable and was not followed.",
				Remediation: "Replace the token file with a regular non-symlink file populated by boveda agent.",
				Details:     details,
			}
		}
		trimmed := strings.TrimSpace(string(data))
		clear(data)
		if trimmed == "" {
			return doctorCheckResult{
				Status:      doctorStatusFail,
				ReasonCode:  "token_file_empty",
				Summary:     "Configured token file is empty.",
				Remediation: "Refresh the token sink via boveda agent before invoking authenticated commands.",
				Details:     details,
			}
		}
		return evaluateTokenStringExpiry(trimmed, state.now, details)
	}

	// Follow exact CLI credential precedence from root.go:
	// 1. Explicit --token flag
	if state.app.tokenChanged && strings.TrimSpace(state.app.token) != "" {
		details["source"] = "flag_token"
		return evaluateTokenStringExpiry(strings.TrimSpace(state.app.token), state.now, details)
	}
	// 2. Explicit --token-file flag
	if state.app.tokenFileChanged && strings.TrimSpace(state.app.tokenFile) != "" {
		return evaluateTokenFile(strings.TrimSpace(state.app.tokenFile))
	}
	// 3. BOVEDA_TOKEN env var
	if envToken := strings.TrimSpace(os.Getenv(envBovedaToken)); envToken != "" {
		details["source"] = "env_token"
		return evaluateTokenStringExpiry(envToken, state.now, details)
	}
	// 4. BOVEDA_TOKEN_FILE env var
	if envTokenFile := strings.TrimSpace(os.Getenv(envBovedaTokenFile)); envTokenFile != "" {
		return evaluateTokenFile(envTokenFile)
	}
	// 5. Ambient Universal Auth / OIDC env vars
	envClientID := strings.TrimSpace(os.Getenv(envBovedaClientID))
	envClientSecret := strings.TrimSpace(os.Getenv(envBovedaClientSecret))
	if envClientID != "" || envClientSecret != "" {
		details["source"] = "token_cache"
		if state.tokenCacheErr != "" {
			return doctorCheckResult{
				Status:      doctorStatusFail,
				ReasonCode:  state.tokenCacheErr,
				Summary:     "Session token cache is malformed or unsafe (symlink/non-regular).",
				Remediation: "Remove the corrupted token-cache.json file so a fresh 0600 cache is created on the next login.",
				Details:     details,
			}
		}
		if envClientID != "" && envClientSecret != "" {
			key := tokenCacheKey(state.resolvedURL, "", envClientID, envClientSecret)
			if entry, exists := state.tokenCache.Entries[key]; exists {
				expiry := effectiveCachedEntryExpiry(entry)
				if expiry.IsZero() {
					return doctorCheckResult{
						Status:      doctorStatusFail,
						ReasonCode:  "token_cache_malformed",
						Summary:     "Cached session entry is missing expiry metadata.",
						Remediation: "Clear token-cache.json and re-authenticate.",
						Details:     details,
					}
				}
				return evaluateExpiryTime(expiry, state.now, details)
			}
		}
		details["source"] = "env_credentials"
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "no_cached_session",
			Summary:     "Environment credentials are configured, but no cached local session token is present.",
			Remediation: "Authenticate to populate a cached short-lived session or use a rotating broker token file.",
			Details:     details,
		}
	}
	if strings.TrimSpace(os.Getenv(envBovedaIdentityID)) != "" ||
		strings.TrimSpace(os.Getenv(envBovedaOIDCIdentityID)) != "" {
		details["source"] = "env_credentials"
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "no_cached_session",
			Summary:     "Environment OIDC identity is configured; no static local session token exists offline.",
			Remediation: "Exchange an OIDC token into a protected token file or session-only profile before running --online checks.",
			Details:     details,
		}
	}

	// 6. Selected profile token_file, session-only/token, or cached Universal Auth token.
	if state.selectedProfile != nil {
		profile := *state.selectedProfile
		if strings.TrimSpace(profile.TokenFile) != "" {
			return evaluateTokenFile(strings.TrimSpace(profile.TokenFile))
		}
		switch {
		case profile.SessionOnly:
			details["source"] = "profile_session_only"
			if !profile.hasToken() {
				return doctorCheckResult{
					Status:      doctorStatusUnknown,
					ReasonCode:  "no_active_session",
					Summary:     "Selected session-only profile has no active session token.",
					Remediation: "Re-authenticate with 'boveda auth enroll --session-only' or 'boveda auth profile set <name> --session-only'.",
					Details:     details,
				}
			}
			if profile.TokenExpiresAt != nil && !profile.TokenExpiresAt.IsZero() {
				return evaluateExpiryTime(profile.TokenExpiresAt.UTC(), state.now, details)
			}
			if profile.hasPlaintextToken() {
				return evaluateTokenStringExpiry(strings.TrimSpace(profile.Token), state.now, details)
			}
			return doctorCheckResult{
				Status:      doctorStatusUnknown,
				ReasonCode:  "session_expiry_unknown",
				Summary:     "Session-only profile token is stored in the vault without recorded expiry metadata; keyring was not unlocked.",
				Remediation: "Re-authenticate with --session-only to record expiry metadata, or run --online when an unlocked session is available.",
				Details:     details,
			}

		case profile.hasToken():
			details["source"] = "profile_token"
			if profile.TokenExpiresAt != nil && !profile.TokenExpiresAt.IsZero() {
				return evaluateExpiryTime(profile.TokenExpiresAt.UTC(), state.now, details)
			}
			if profile.hasPlaintextToken() {
				return evaluateTokenStringExpiry(strings.TrimSpace(profile.Token), state.now, details)
			}
			return doctorCheckResult{
				Status:      doctorStatusUnknown,
				ReasonCode:  "session_expiry_unknown",
				Summary:     "Profile token is stored in the credential vault without local expiry metadata; backend was not unlocked.",
				Remediation: "Use short-lived --session-only profiles or a rotating broker token file so local expiry can be audited offline.",
				Details:     details,
			}

		case strings.TrimSpace(profile.ClientID) != "" || profile.hasClientSecret():
			details["source"] = "token_cache"
			if state.tokenCacheErr != "" {
				return doctorCheckResult{
					Status:      doctorStatusFail,
					ReasonCode:  state.tokenCacheErr,
					Summary:     "Session token cache is malformed or unsafe (symlink/non-regular).",
					Remediation: "Remove the corrupted token-cache.json file so a fresh 0600 cache is created on the next login.",
					Details:     details,
				}
			}
			// If the endpoint was overridden away from the profile URL, avoid matching a different endpoint's cache entry.
			if strings.TrimSpace(profile.URL) != "" &&
				normalizeCacheBaseURL(state.resolvedURL) != normalizeCacheBaseURL(profile.URL) {
				return doctorCheckResult{
					Status:      doctorStatusUnknown,
					ReasonCode:  "session_expiry_unknown",
					Summary:     "Endpoint URL overrides the selected profile URL; cached session expiry for the overridden endpoint could not be verified offline.",
					Remediation: "Authenticate against the overridden endpoint or clear the URL override to inspect the profile session.",
					Details:     details,
				}
			}
			entry, found := findBestCachedTokenForProfile(state.tokenCache, state.selectedProfileName)
			if !found {
				return doctorCheckResult{
					Status:      doctorStatusUnknown,
					ReasonCode:  "no_cached_session",
					Summary:     "No cached Universal Auth session token is present for the selected profile.",
					Remediation: "Authenticate to populate a cached short-lived session token before running --online checks.",
					Details:     details,
				}
			}
			expiry := effectiveCachedEntryExpiry(entry)
			if expiry.IsZero() {
				return doctorCheckResult{
					Status:      doctorStatusFail,
					ReasonCode:  "token_cache_malformed",
					Summary:     "Cached session entry is missing expiry metadata.",
					Remediation: "Clear token-cache.json and re-authenticate.",
					Details:     details,
				}
			}
			return evaluateExpiryTime(expiry, state.now, details)

		case strings.TrimSpace(profile.IdentityID) != "":
			details["source"] = "profile_oidc"
			return doctorCheckResult{
				Status:      doctorStatusUnknown,
				ReasonCode:  "no_active_session",
				Summary:     "Selected profile uses OIDC exchange; no static local session token exists offline.",
				Remediation: "Exchange an OIDC token into a protected token file or session-only profile before running --online checks.",
				Details:     details,
			}
		}
	}

	// 4. No explicit session source, but inspect token-cache.json if it exists.
	if state.tokenCacheErr != "" {
		details["source"] = "token_cache"
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  state.tokenCacheErr,
			Summary:     "Session token cache is malformed or unsafe (symlink/non-regular).",
			Remediation: "Remove the corrupted token-cache.json file so a fresh 0600 cache is created on next use.",
			Details:     details,
		}
	}
	if state.tokenCacheExists && len(state.tokenCache.Entries) > 0 {
		details["source"] = "token_cache"
		entry, found := findBestCachedTokenAny(state.tokenCache)
		if found {
			expiry := effectiveCachedEntryExpiry(entry)
			if expiry.IsZero() {
				return doctorCheckResult{
					Status:      doctorStatusFail,
					ReasonCode:  "token_cache_malformed",
					Summary:     "Cached session entry is missing expiry metadata.",
					Remediation: "Clear token-cache.json and re-authenticate.",
					Details:     details,
				}
			}
			return evaluateExpiryTime(expiry, state.now, details)
		}
	}

	return doctorCheckResult{
		Status:     doctorStatusSkipped,
		ReasonCode: "no_session_configured",
		Summary:    "No active session token, token file, or cached session is configured.",
		Details:    details,
	}
}

func evaluateTokenStringExpiry(accessToken string, now time.Time, details map[string]any) doctorCheckResult {
	expiresAt, maxExpiresAt := parseTokenClaimsExpiry(accessToken)
	effective := expiresAt
	if !maxExpiresAt.IsZero() && (effective.IsZero() || maxExpiresAt.Before(effective)) {
		effective = maxExpiresAt
	}
	if effective.IsZero() {
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "token_expiry_unparseable",
			Summary:     "Token does not carry parseable Boveda expiry claims; offline expiry is unknown.",
			Remediation: "Use short-lived Boveda session tokens or verify active session expiry with --online.",
			Details:     details,
		}
	}
	return evaluateExpiryTime(effective, now, details)
}

func evaluateExpiryTime(effectiveExpiry, now time.Time, details map[string]any) doctorCheckResult {
	remaining := effectiveExpiry.UTC().Sub(now.UTC())
	details["expires_in_seconds"] = int64(remaining.Seconds())
	if !now.UTC().Before(effectiveExpiry.UTC()) {
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "session_expired",
			Summary:     "Active local session token has expired.",
			Remediation: "Re-authenticate or allow boveda agent to rotate a fresh short-lived token.",
			Details:     details,
		}
	}
	if !effectiveExpiry.UTC().After(now.UTC().Add(doctorSessionExpiryWarnWindow)) {
		return doctorCheckResult{
			Status:      doctorStatusWarn,
			ReasonCode:  "session_expiring_soon",
			Summary:     fmt.Sprintf("Active local session token expires within %d seconds.", int64(remaining.Seconds())),
			Remediation: "Renew or rotate the active session token soon (within 5 minutes of expiry).",
			Details:     details,
		}
	}
	return doctorCheckResult{
		Status:     doctorStatusPass,
		ReasonCode: "session_valid",
		Summary:    "Active local session token is unexpired.",
		Details:    details,
	}
}

func effectiveCachedEntryExpiry(entry cachedTokenEntry) time.Time {
	effective := entry.effectiveExpiry()
	if strings.TrimSpace(entry.AccessToken) != "" {
		parsedExp, parsedMaxExp := parseTokenClaimsExpiry(strings.TrimSpace(entry.AccessToken))
		for _, candidate := range []time.Time{parsedExp, parsedMaxExp} {
			if !candidate.IsZero() && (effective.IsZero() || candidate.Before(effective)) {
				effective = candidate
			}
		}
	}
	return effective
}

func findBestCachedTokenForProfile(store tokenCacheStore, profileName string) (cachedTokenEntry, bool) {
	trimmed := strings.TrimSpace(profileName)
	var (
		best   cachedTokenEntry
		found  bool
		bestID string
	)
	for key, entry := range store.Entries {
		if strings.TrimSpace(entry.Profile) != trimmed {
			continue
		}
		if !found || isBetterCachedEntry(entry, key, best, bestID) {
			best = entry
			bestID = key
			found = true
		}
	}
	return best, found
}

func findBestCachedTokenAny(store tokenCacheStore) (cachedTokenEntry, bool) {
	var (
		best   cachedTokenEntry
		found  bool
		bestID string
	)
	for key, entry := range store.Entries {
		if !found || isBetterCachedEntry(entry, key, best, bestID) {
			best = entry
			bestID = key
			found = true
		}
	}
	return best, found
}

func isBetterCachedEntry(candidate cachedTokenEntry, candidateKey string, current cachedTokenEntry, currentKey string) bool {
	candExp := effectiveCachedEntryExpiry(candidate)
	currExp := effectiveCachedEntryExpiry(current)
	if !candExp.Equal(currExp) {
		return candExp.After(currExp)
	}
	if !candidate.UpdatedAt.Equal(current.UpdatedAt) {
		return candidate.UpdatedAt.After(current.UpdatedAt)
	}
	return candidateKey < currentKey
}

// 8. binary.provenance
func checkDoctorBinaryProvenance(_ context.Context, state *doctorEvalState) doctorCheckResult {
	receiptPath := state.opts.receiptPath
	if receiptPath == "" {
		defaultPath, err := releaseverify.DefaultReceiptPath()
		if err != nil {
			return doctorCheckResult{
				Status:      doctorStatusUnknown,
				ReasonCode:  "receipt_path_unresolvable",
				Summary:     "Unable to resolve default verification receipt path; binary provenance is unknown.",
				Remediation: "Pass --receipt <path> or set HOME / XDG_CONFIG_HOME to inspect cached installation verification evidence.",
				Details: map[string]any{
					"receipt_status": string(releaseverify.ReceiptStatusMissing),
				},
			}
		}
		receiptPath = defaultPath
	}

	binaryPath, err := state.app.resolveExecutablePath()
	if err != nil || strings.TrimSpace(binaryPath) == "" {
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "binary_hash_unavailable",
			Summary:     "Unable to resolve the running binary path for provenance digest comparison.",
			Remediation: "Verify the installed binary independently using scripts/install-verified.sh or scripts/install-verified.ps1.",
		}
	}

	policy := releaseverify.DefaultPolicy()
	checkResult, err := releaseverify.VerifyBinaryAgainstReceipt(binaryPath, receiptPath, policy)
	if err != nil {
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "binary_hash_unavailable",
			Summary:     "Unable to hash the running binary for cached verification receipt comparison.",
			Remediation: "Verify the installed binary independently using scripts/install-verified.sh or scripts/install-verified.ps1.",
		}
	}

	switch checkResult.Status {
	case releaseverify.ReceiptStatusCachedMatch:
		details := map[string]any{
			"evidence_kind":  releaseverify.EvidenceKindCachedReceipt,
			"receipt_status": string(releaseverify.ReceiptStatusCachedMatch),
		}
		if checkResult.Receipt != nil {
			details["receipt_version"] = checkResult.Receipt.Version
			details["receipt_commit"] = checkResult.Receipt.Commit
			details["receipt_verified_at"] = checkResult.Receipt.VerifiedAt.UTC().Format(time.RFC3339)
		}
		return doctorCheckResult{
			Status:     doctorStatusPass,
			ReasonCode: "cached_receipt_match",
			Summary:    "Running binary SHA-256 matches cached installation receipt (cached local evidence, not live attestation).",
			Details:    details,
		}

	case releaseverify.ReceiptStatusMissing:
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "receipt_missing",
			Summary:     "No cached installation verification receipt found; binary provenance is unknown.",
			Remediation: "Verify the release independently with scripts/install-verified.sh (or scripts/install-verified.ps1) using cosign and gh attestation verify to record a local receipt.",
			Details: map[string]any{
				"receipt_status": string(releaseverify.ReceiptStatusMissing),
			},
		}

	case releaseverify.ReceiptStatusInvalid:
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "receipt_invalid",
			Summary:     "Cached installation verification receipt is malformed, untrusted, or unsafe (symlink/non-regular).",
			Remediation: "Remove the untrusted receipt and re-verify the binary independently with scripts/install-verified.sh or scripts/install-verified.ps1.",
			Details: map[string]any{
				"receipt_status": string(releaseverify.ReceiptStatusInvalid),
			},
		}

	case releaseverify.ReceiptStatusMismatch:
		return doctorCheckResult{
			Status:      doctorStatusFail,
			ReasonCode:  "binary_digest_mismatch",
			Summary:     "Running binary SHA-256 digest does not match the cached installation verification receipt.",
			Remediation: "Stop using this binary until you independently verify its release archive and binary digest with cosign and gh attestation verify.",
			Details: map[string]any{
				"receipt_status": string(releaseverify.ReceiptStatusMismatch),
			},
		}

	default:
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  "receipt_status_unknown",
			Summary:     "Binary provenance status could not be determined from local evidence.",
			Remediation: "Re-verify the binary independently using scripts/install-verified.sh or scripts/install-verified.ps1.",
		}
	}
}

// 9. online.whoami
func checkDoctorOnlineWhoAmI(ctx context.Context, state *doctorEvalState) doctorCheckResult {
	if !state.opts.online {
		return doctorCheckResult{
			Status:     doctorStatusSkipped,
			ReasonCode: "online_not_requested",
			Summary:    "Online whoami check skipped in offline mode (pass --online to inspect active identity).",
		}
	}

	incomplete := func(reasonCode, summary, remediation string, extra map[string]any) doctorCheckResult {
		state.onlineIncomplete = true
		details := map[string]any{
			"incomplete": true,
		}
		maps.Copy(details, extra)
		return doctorCheckResult{
			Status:      doctorStatusUnknown,
			ReasonCode:  reasonCode,
			Summary:     summary,
			Remediation: remediation,
			Details:     details,
		}
	}

	if state.explicitProfileMissing {
		return incomplete(
			"online_incomplete_profile_not_found",
			"Online whoami check incomplete: selected profile does not exist.",
			"Select a valid profile with --profile / BOVEDA_PROFILE before running --online.",
			nil,
		)
	}

	endpointStatus, endpointReason, _, _ := classifyEndpointTransport(state.resolvedURL)
	if endpointStatus == doctorStatusFail {
		return incomplete(
			"online_incomplete_insecure_endpoint",
			"Online whoami check aborted before sending credentials because the endpoint URL is invalid or insecure.",
			endpointRemediation(endpointReason),
			map[string]any{"endpoint_reason": endpointReason},
		)
	}

	bearerToken, tokenSource, tokenErrCode := state.resolveExistingOnlineToken(ctx)
	if tokenErrCode != "" {
		return incomplete(
			tokenErrCode,
			onlineTokenErrorSummary(tokenErrCode),
			onlineTokenErrorRemediation(tokenErrCode),
			nil,
		)
	}

	// Build a dedicated HTTP client with redirects disabled and zero retries (at most 1 request).
	baseTransport := http.DefaultTransport
	requestTimeout := doctorOnlineRequestTimeout
	if state.app.httpClient != nil {
		if state.app.httpClient.Transport != nil {
			baseTransport = state.app.httpClient.Transport
		}
		if state.app.httpClient.Timeout > 0 && state.app.httpClient.Timeout < requestTimeout {
			requestTimeout = state.app.httpClient.Timeout
		}
	}
	noRedirectHTTP := &http.Client{
		Transport: baseTransport,
		Timeout:   requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errDoctorRedirectBlocked
		},
	}

	apiClient, err := client.New(
		state.resolvedURL,
		client.WithHTTPClient(noRedirectHTTP),
		client.WithRequestTimeout(requestTimeout),
		client.WithMaxAttempts(1),
		client.WithToken(bearerToken),
	)
	if err != nil {
		return incomplete(
			"online_incomplete_insecure_endpoint",
			"Online whoami check could not initialize HTTP client for the configured endpoint.",
			"Configure a valid https:// (or loopback http://) Boveda endpoint URL.",
			nil,
		)
	}

	response, err := apiClient.WhoAmI(ctx)
	if err != nil {
		return classifyOnlineWhoAmIError(err, incomplete)
	}

	listener, listenerValid := canonicalDoctorListener(response.Listener)
	authType, authTypeValid := canonicalDoctorAuthType(response.AuthType)
	networkScope, networkScopeValid := canonicalDoctorNetworkScope(response.NetworkScope)
	agentAccess, agentAccessValid := canonicalDoctorAgentAccess(response.AgentAccess)
	if strings.TrimSpace(response.IdentityID) == "" ||
		!listenerValid ||
		!authTypeValid ||
		!networkScopeValid ||
		!agentAccessValid {
		return incomplete(
			"online_incomplete_invalid_response",
			"Online whoami returned an empty, malformed, or unrecognized response payload.",
			"Verify the configured endpoint points to a supported Boveda server.",
			nil,
		)
	}

	sanitizedResponse := response
	sanitizedResponse.Listener = listener
	sanitizedResponse.AuthType = authType
	sanitizedResponse.NetworkScope = networkScope
	sanitizedResponse.AgentAccess = agentAccess
	state.onlineResult = &sanitizedResponse

	details := map[string]any{
		"token_source":     tokenSource,
		"listener":         listener,
		"auth_type":        authType,
		"network_scope":    networkScope,
		"is_admin":         response.IsAdmin,
		"agent_restricted": agentAccess != "",
	}
	if agentAccess != "" {
		details["agent_access"] = agentAccess
	}
	if state.opts.expectedListener != "" {
		details["expected_listener"] = state.opts.expectedListener
	}

	var warnings []string
	if response.ExpiresAt != nil && !response.ExpiresAt.IsZero() {
		remaining := response.ExpiresAt.UTC().Sub(state.now)
		details["expires_in_seconds"] = int64(remaining.Seconds())
		if !state.now.Before(response.ExpiresAt.UTC()) {
			return doctorCheckResult{
				Status:      doctorStatusFail,
				ReasonCode:  "session_expired",
				Summary:     "Server reported that the active session token is expired.",
				Remediation: "Re-authenticate or rotate the active session token.",
				Details:     details,
			}
		}
		if !response.ExpiresAt.UTC().After(state.now.Add(doctorSessionExpiryWarnWindow)) {
			warnings = append(warnings, "session_expiring_soon")
		}
	}

	if state.opts.expectedListener != "" && listener != state.opts.expectedListener {
		warnings = append(warnings, "unexpected_listener")
	}

	slices.Sort(warnings)
	if len(warnings) > 0 {
		details["findings"] = warnings
		summaryParts := make([]string, 0, len(warnings))
		var remediationParts []string
		for _, code := range warnings {
			switch code {
			case "unexpected_listener":
				summaryParts = append(summaryParts, fmt.Sprintf("connected to %q listener instead of expected %q", listener, state.opts.expectedListener))
				remediationParts = append(remediationParts, "Verify --url / BOVEDA_URL points to the intended Boveda listener.")
			case "session_expiring_soon":
				summaryParts = append(summaryParts, "active session expires within 5 minutes")
				remediationParts = append(remediationParts, "Renew or rotate the active session token soon.")
			}
		}
		if agentAccess != "" {
			summaryParts = append(summaryParts, fmt.Sprintf("agent_access=%s", agentAccess))
		}
		return doctorCheckResult{
			Status:      doctorStatusWarn,
			ReasonCode:  warnings[0],
			Summary:     "Online whoami succeeded with warnings: " + strings.Join(summaryParts, "; ") + ".",
			Remediation: strings.Join(remediationParts, " "),
			Details:     details,
		}
	}

	summary := fmt.Sprintf("Online whoami succeeded on %s listener (auth_type=%s).", listener, authType)
	if agentAccess != "" {
		summary = fmt.Sprintf("Online whoami succeeded on %s listener (auth_type=%s, agent_access=%s).", listener, authType, agentAccess)
	}
	return doctorCheckResult{
		Status:     doctorStatusPass,
		ReasonCode: "online_whoami_ok",
		Summary:    summary,
		Details:    details,
	}
}

func (state *doctorEvalState) resolveExistingOnlineToken(ctx context.Context) (string, string, string) {
	checkLocalNotExpired := func(token string) bool {
		exp, maxExp := parseTokenClaimsExpiry(token)
		effective := exp
		if !maxExp.IsZero() && (effective.IsZero() || maxExp.Before(effective)) {
			effective = maxExp
		}
		return effective.IsZero() || state.now.Before(effective)
	}

	// 1. Explicit --token flag.
	if state.app.tokenChanged && strings.TrimSpace(state.app.token) != "" {
		tok := strings.TrimSpace(state.app.token)
		if !checkLocalNotExpired(tok) {
			return "", "", "online_incomplete_session_expired"
		}
		return tok, "flag_token", ""
	}

	// 2. Explicit --token-file flag.
	if state.app.tokenFileChanged && strings.TrimSpace(state.app.tokenFile) != "" {
		return state.readOnlineTokenFile(strings.TrimSpace(state.app.tokenFile), checkLocalNotExpired)
	}

	// 3. BOVEDA_TOKEN env var.
	if envToken := strings.TrimSpace(os.Getenv(envBovedaToken)); envToken != "" {
		if !checkLocalNotExpired(envToken) {
			return "", "", "online_incomplete_session_expired"
		}
		return envToken, "env_token", ""
	}

	// 4. BOVEDA_TOKEN_FILE env var.
	if envTokenFile := strings.TrimSpace(os.Getenv(envBovedaTokenFile)); envTokenFile != "" {
		return state.readOnlineTokenFile(envTokenFile, checkLocalNotExpired)
	}

	// 4b. Ambient Universal Auth env credentials: use an existing unexpired cached token ONLY (no login).
	envClientID := strings.TrimSpace(os.Getenv(envBovedaClientID))
	envClientSecret := strings.TrimSpace(os.Getenv(envBovedaClientSecret))
	if envClientID != "" || envClientSecret != "" {
		if envClientID == "" || envClientSecret == "" || state.tokenCacheErr != "" {
			return "", "", "online_incomplete_no_session"
		}
		key := tokenCacheKey(state.resolvedURL, "", envClientID, envClientSecret)
		entry, exists := state.tokenCache.Entries[key]
		if !exists || strings.TrimSpace(entry.AccessToken) == "" {
			return "", "", "online_incomplete_no_session"
		}
		expiry := effectiveCachedEntryExpiry(entry)
		if expiry.IsZero() || !state.now.Before(expiry) {
			return "", "", "online_incomplete_session_expired"
		}
		return strings.TrimSpace(entry.AccessToken), "token_cache", ""
	}

	// 5. Selected profile (no login, no refresh, no keyring prompts!).
	if state.selectedProfile == nil {
		return "", "", "online_incomplete_no_session"
	}
	profile := *state.selectedProfile

	if strings.TrimSpace(profile.TokenFile) != "" {
		return state.readOnlineTokenFile(strings.TrimSpace(profile.TokenFile), checkLocalNotExpired)
	}

	if profile.hasToken() {
		if profile.TokenExpiresAt != nil && !profile.TokenExpiresAt.IsZero() && !state.now.Before(profile.TokenExpiresAt.UTC()) {
			return "", "", "online_incomplete_session_expired"
		}
		if profile.hasPlaintextToken() {
			tok := strings.TrimSpace(profile.Token)
			if !checkLocalNotExpired(tok) {
				return "", "", "online_incomplete_session_expired"
			}
			return tok, "profile_token", ""
		}

		// Vault-backed token: NEVER call OS keyrings (which may prompt for unlock or ACL approval)
		// and never read from an encrypted vault file with unsafe path/ancestors/permissions.
		rawToken, errCode := state.readNonInteractiveVaultAccount(ctx, profile.TokenBackend, credstore.ProfileTokenAccount(state.selectedProfileName))
		if errCode != "" {
			return "", "", errCode
		}
		trimmed := strings.TrimSpace(rawToken)
		if trimmed == "" {
			return "", "", "online_incomplete_no_session"
		}
		if !checkLocalNotExpired(trimmed) {
			return "", "", "online_incomplete_session_expired"
		}
		return trimmed, "profile_vault_token", ""
	}

	// Universal Auth profile: require an exact tokenCacheKey match for the resolved endpoint,
	// profile scope, client ID, and client secret so a cached token is never sent to a different
	// endpoint or credential context.
	if strings.TrimSpace(profile.ClientID) != "" && profile.hasClientSecret() {
		if state.tokenCacheErr != "" {
			return "", "", "online_incomplete_no_session"
		}
		var clientSecret string
		if profile.hasPlaintextClientSecret() {
			clientSecret = strings.TrimSpace(profile.ClientSecret)
		} else {
			secret, errCode := state.readNonInteractiveVaultAccount(ctx, profile.ClientSecretBackend, credstore.ProfileClientSecretAccount(state.selectedProfileName))
			if errCode != "" {
				return "", "", errCode
			}
			clientSecret = strings.TrimSpace(secret)
		}
		if clientSecret == "" {
			return "", "", "online_incomplete_no_session"
		}
		key := tokenCacheKey(state.resolvedURL, state.selectedProfileName, profile.ClientID, clientSecret)
		entry, exists := state.tokenCache.Entries[key]
		if !exists || strings.TrimSpace(entry.AccessToken) == "" {
			return "", "", "online_incomplete_no_session"
		}
		expiry := effectiveCachedEntryExpiry(entry)
		if expiry.IsZero() || !state.now.Before(expiry) {
			return "", "", "online_incomplete_session_expired"
		}
		return strings.TrimSpace(entry.AccessToken), "token_cache", ""
	}

	return "", "", "online_incomplete_no_session"
}

func (state *doctorEvalState) readNonInteractiveVaultAccount(ctx context.Context, backendRaw, account string) (string, string) {
	backendName, err := credstore.ParseBackendName(backendRaw)
	if err != nil {
		return "", "online_incomplete_backend_unavailable"
	}
	if backendName != credstore.BackendFile && state.app.credManager == nil {
		return "", "online_incomplete_backend_locked"
	}

	if backendName == credstore.BackendFile && state.app.credManager == nil {
		vaultCheck := inspectDoctorPath(state.vaultFilePath, doctorPathPrivateFile, "", nil)
		if !vaultCheck.Exists || vaultCheck.Status == doctorStatusFail {
			return "", "online_incomplete_backend_unavailable"
		}
		if keyFile := strings.TrimSpace(os.Getenv(envBovedaVaultKeyFile)); keyFile != "" {
			keyCheck := inspectDoctorPath(keyFile, doctorPathPrivateFile, "", nil)
			if !keyCheck.Exists || keyCheck.Status == doctorStatusFail {
				return "", "online_incomplete_backend_unavailable"
			}
		}
		if passFile := strings.TrimSpace(os.Getenv(envBovedaVaultPassphraseFile)); passFile != "" {
			passCheck := inspectDoctorPath(passFile, doctorPathPrivateFile, "", nil)
			if !passCheck.Exists || passCheck.Status == doctorStatusFail {
				return "", "online_incomplete_backend_unavailable"
			}
		}
	}

	probeReport, _, modeErr := state.ensureVaultProbe(ctx)
	if modeErr {
		return "", "online_incomplete_backend_unavailable"
	}
	var backendState credstore.BackendProbeState
	for _, probe := range probeReport.Backends {
		if probe.Name == backendName {
			backendState = probe.State
			break
		}
	}
	if backendState != credstore.ProbeStateReady {
		return "", "online_incomplete_backend_locked"
	}

	var (
		rawValue string
		getErr   error
	)
	if state.app.credManager != nil {
		rawValue, getErr = state.app.credManager.GetFrom(ctx, backendName, account)
	} else {
		fileBackend := credstore.NewFileBackend(credstore.FileOptions{
			Path:               state.vaultFilePath,
			Passphrase:         os.Getenv(envBovedaVaultPassphrase),
			PassphraseFilePath: strings.TrimSpace(os.Getenv(envBovedaVaultPassphraseFile)),
			KeyFilePath:        strings.TrimSpace(os.Getenv(envBovedaVaultKeyFile)),
			Stdin:              nil,
			Stderr:             io.Discard,
			Prompt:             nil,
		})
		rawValue, getErr = fileBackend.Get(ctx, account)
	}
	if getErr != nil {
		return "", "online_incomplete_backend_locked"
	}
	return rawValue, ""
}

func canonicalDoctorListener(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case client.ListenerWorkload:
		return client.ListenerWorkload, true
	case client.ListenerAdmin:
		return client.ListenerAdmin, true
	default:
		return "", false
	}
}

func canonicalDoctorAuthType(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case client.AuthTypeUniversal:
		return client.AuthTypeUniversal, true
	case client.AuthTypeOIDC:
		return client.AuthTypeOIDC, true
	case client.AuthTypeAdmin:
		return client.AuthTypeAdmin, true
	default:
		return "", false
	}
}

func canonicalDoctorNetworkScope(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case client.NetworkScopePrivateOnly:
		return client.NetworkScopePrivateOnly, true
	case client.NetworkScopeAny:
		return client.NetworkScopeAny, true
	default:
		return "", false
	}
}

func canonicalDoctorAgentAccess(raw string) (string, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", true
	}
	if client.ValidAgentAccess(trimmed) {
		return trimmed, true
	}
	return "", false
}

func (state *doctorEvalState) readOnlineTokenFile(path string, checkLocalNotExpired func(string) bool) (string, string, string) {
	data, exists, reason := readDoctorRegularFileNoFollow(path, maxDoctorTokenFileBytes)
	if !exists {
		return "", "", "online_incomplete_no_session"
	}
	if reason != "" {
		return "", "", "online_incomplete_token_file_unsafe"
	}
	trimmed := strings.TrimSpace(string(data))
	clear(data)
	if trimmed == "" {
		return "", "", "online_incomplete_no_session"
	}
	if !checkLocalNotExpired(trimmed) {
		return "", "", "online_incomplete_session_expired"
	}
	return trimmed, "token_file", ""
}

func onlineTokenErrorSummary(code string) string {
	switch code {
	case "online_incomplete_session_expired":
		return "Online whoami check incomplete: existing local session token is expired (no automatic refresh performed)."
	case "online_incomplete_backend_locked":
		return "Online whoami check incomplete: stored session token backend cannot be read without interactive unlock."
	case "online_incomplete_backend_unavailable":
		return "Online whoami check incomplete: stored session token backend is unavailable."
	case "online_incomplete_token_file_unsafe":
		return "Online whoami check incomplete: configured token file is a symlink, non-regular file, or unreadable."
	default:
		return "Online whoami check incomplete: no existing unexpired session token or token file is available (no login performed)."
	}
}

func onlineTokenErrorRemediation(code string) string {
	switch code {
	case "online_incomplete_session_expired":
		return "Re-authenticate or rotate the token sink before re-running 'boveda doctor security --online'."
	case "online_incomplete_backend_locked":
		return "Use a rotating --token-file broker sink, cached session, or non-interactive keyfile before re-running --online."
	case "online_incomplete_token_file_unsafe":
		return "Point --token-file / BOVEDA_TOKEN_FILE to a regular non-symlink token sink file."
	default:
		return "Provide an existing unexpired session (cached Universal Auth session or rotating token file) and re-run 'boveda doctor security --online'."
	}
}

func classifyOnlineWhoAmIError(
	err error,
	incomplete func(reasonCode, summary, remediation string, extra map[string]any) doctorCheckResult,
) doctorCheckResult {
	if errors.Is(err, errDoctorRedirectBlocked) {
		return incomplete(
			"online_incomplete_redirect_blocked",
			"Online whoami check aborted because the server returned an HTTP redirect (redirects are disabled).",
			"Configure --url / BOVEDA_URL directly to the canonical Boveda HTTPS endpoint without redirects.",
			nil,
		)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return incomplete(
			"online_incomplete_timeout",
			"Online whoami request timed out.",
			"Verify network connectivity to the configured Boveda endpoint and retry.",
			nil,
		)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return incomplete(
			"online_incomplete_timeout",
			"Online whoami request timed out.",
			"Verify network connectivity to the configured Boveda endpoint and retry.",
			nil,
		)
	}
	if client.IsUnauthorized(err) {
		return incomplete(
			"online_incomplete_unauthorized",
			"Online whoami request was rejected as unauthorized (HTTP 401); no login fallback was attempted.",
			"Re-authenticate or rotate the session token and re-run 'boveda doctor security --online'.",
			map[string]any{"http_status": http.StatusUnauthorized},
		)
	}
	if client.IsForbidden(err) {
		return incomplete(
			"online_incomplete_forbidden",
			"Online whoami request was rejected as forbidden (HTTP 403).",
			"Verify identity network scope, allowed CIDRs, and target listener.",
			map[string]any{"http_status": http.StatusForbidden},
		)
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return incomplete(
			"online_incomplete_api_error",
			fmt.Sprintf("Online whoami request returned HTTP %d.", apiErr.StatusCode),
			"Verify the target Boveda server health and endpoint URL.",
			map[string]any{"http_status": apiErr.StatusCode},
		)
	}
	return incomplete(
		"online_incomplete_request_failed",
		"Online whoami request failed due to a transport or response error.",
		"Verify connectivity and TLS configuration for the configured Boveda endpoint.",
		nil,
	)
}

// 10. online.policy_scope
func checkDoctorOnlinePolicyScope(_ context.Context, state *doctorEvalState) doctorCheckResult {
	if !state.opts.online {
		return doctorCheckResult{
			Status:     doctorStatusSkipped,
			ReasonCode: "online_not_requested",
			Summary:    "Online policy scope check skipped in offline mode (pass --online to inspect effective privileges).",
		}
	}
	if state.onlineResult == nil {
		return doctorCheckResult{
			Status:     doctorStatusSkipped,
			ReasonCode: "online_whoami_incomplete",
			Summary:    "Online policy scope check skipped because online whoami did not complete.",
		}
	}

	response := *state.onlineResult
	agentAccess := strings.TrimSpace(response.AgentAccess)
	details := map[string]any{
		"is_admin":          response.IsAdmin,
		"network_scope":     strings.TrimSpace(response.NetworkScope),
		"policy_rule_count": len(response.Policies),
		"agent_restricted":  agentAccess != "",
	}
	if agentAccess != "" {
		details["agent_access"] = agentAccess
	}

	var (
		hasAdminScope       bool
		hasBroadWildcard    bool
		hasWriteAllowPolicy bool
	)

	if response.IsAdmin || strings.EqualFold(strings.TrimSpace(response.AuthType), client.AuthTypeAdmin) {
		hasAdminScope = true
	}

	for _, rule := range response.Policies {
		if !strings.EqualFold(strings.TrimSpace(rule.Effect), client.PolicyEffectAllow) {
			continue
		}
		if ruleGrantsBroadWildcard(rule) {
			hasBroadWildcard = true
		}
		for _, action := range rule.Actions {
			switch strings.ToLower(strings.TrimSpace(action)) {
			case client.ActionAdmin:
				hasAdminScope = true
				hasWriteAllowPolicy = true
			case client.ActionAll:
				hasBroadWildcard = true
				hasWriteAllowPolicy = true
			case client.ActionWrite, client.ActionDelete:
				hasWriteAllowPolicy = true
			}
		}
	}

	writeBlockedByAgentCeiling := agentAccess == client.AgentAccessMetadata || agentAccess == client.AgentAccessRead
	hasPublicWrite := strings.EqualFold(strings.TrimSpace(response.NetworkScope), client.NetworkScopeAny) &&
		(hasAdminScope || hasWriteAllowPolicy) &&
		!writeBlockedByAgentCeiling

	var findings []string
	if hasAdminScope {
		findings = append(findings, "admin_scope")
	}
	if hasBroadWildcard {
		findings = append(findings, "broad_wildcard_grants")
	}
	if hasPublicWrite {
		findings = append(findings, "public_write_scope")
	}
	slices.Sort(findings)

	if len(findings) > 0 {
		details["findings"] = findings
		primaryCode := findings[0]
		if len(findings) > 1 {
			primaryCode = "policy_scope_broad"
		}
		summary := fmt.Sprintf("Effective identity has elevated scope warnings (%s).", strings.Join(findings, ", "))
		if agentAccess != "" {
			summary = fmt.Sprintf("Effective identity (agent_access=%s) has elevated scope warnings (%s).", agentAccess, strings.Join(findings, ", "))
		}
		return doctorCheckResult{
			Status:      doctorStatusWarn,
			ReasonCode:  primaryCode,
			Summary:     summary,
			Remediation: "Use a dedicated least-privilege non-admin identity with explicit project/env/path policies and network_scope=private_only for write-capable access.",
			Details:     details,
		}
	}

	if agentAccess != "" {
		return doctorCheckResult{
			Status:     doctorStatusPass,
			ReasonCode: "policy_scope_agent_restricted",
			Summary:    fmt.Sprintf("Effective identity is least-privilege scoped with server-enforced agent_access=%s restriction.", agentAccess),
			Details:    details,
		}
	}

	return doctorCheckResult{
		Status:     doctorStatusPass,
		ReasonCode: "policy_scope_least_privilege",
		Summary:    "Effective identity has no admin scope, broad wildcard grants, or public write exposure.",
		Details:    details,
	}
}

func ruleGrantsBroadWildcard(rule client.PolicyRule) bool {
	for _, project := range rule.Projects {
		trimmed := strings.TrimSpace(project)
		if trimmed == "*" || trimmed == "**" {
			return true
		}
	}
	for _, env := range rule.Environments {
		trimmed := strings.TrimSpace(env)
		if trimmed == "*" || trimmed == "**" {
			return true
		}
	}
	for _, pathPattern := range rule.Paths {
		switch strings.TrimSpace(pathPattern) {
		case "*", "**", "/*", "/**":
			return true
		}
	}
	for _, action := range rule.Actions {
		if strings.TrimSpace(action) == client.ActionAll {
			return true
		}
	}
	return false
}

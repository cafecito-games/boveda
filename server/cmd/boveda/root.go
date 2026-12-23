// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/broker"
	"github.com/cafecito-games/boveda/server/internal/credstore"
)

const (
	defaultServerURL = "http://127.0.0.1:8444"

	envBovedaURL                 = "BOVEDA_URL"
	envBovedaToken               = "BOVEDA_TOKEN"
	envBovedaTokenFile           = "BOVEDA_TOKEN_FILE"
	envBovedaProfile             = "BOVEDA_PROFILE"
	envBovedaClientID            = "BOVEDA_CLIENT_ID"
	envBovedaClientSecret        = "BOVEDA_CLIENT_SECRET"
	envBovedaIdentityID          = "BOVEDA_IDENTITY_ID"
	envBovedaOIDCIdentityID      = "BOVEDA_OIDC_IDENTITY_ID"
	envBovedaOIDCAudience        = "BOVEDA_OIDC_AUDIENCE"
	envBovedaOIDCJWT             = "BOVEDA_OIDC_JWT"
	envBovedaKEK                 = "BOVEDA_KEK"
	envBootstrapAdminToken       = "BOVEDA_BOOTSTRAP_ADMIN_TOKEN"
	envBovedaVaultBackend        = "BOVEDA_VAULT_BACKEND"
	envBovedaVaultPassphrase     = "BOVEDA_VAULT_PASSPHRASE"
	envBovedaVaultPassphraseFile = "BOVEDA_VAULT_PASSPHRASE_FILE"
	envBovedaVaultKeyFile        = "BOVEDA_VAULT_KEY_FILE"

	exitCodeOK       = 0
	exitCodeFailure  = 1
	exitCodeUsage    = 2
	exitCodeAuth     = 3
	exitCodeNotFound = 4
)

type cliError struct {
	exitCode  int
	code      string
	message   string
	err       error
	silent    bool
	sanitized bool
}

func (e *cliError) Error() string {
	if e.message != "" {
		return e.message
	}
	if e.err != nil {
		return e.err.Error()
	}
	return "command failed"
}

func (e *cliError) Unwrap() error {
	return e.err
}

func usageError(format string, args ...any) error {
	return &cliError{
		exitCode: exitCodeUsage,
		message:  fmt.Sprintf(format, args...),
	}
}

func runtimeError(err error) error {
	if err == nil {
		return nil
	}
	var coded *cliError
	if errors.As(err, &coded) {
		return err
	}
	return &cliError{
		exitCode: exitCodeFailure,
		message:  err.Error(),
		err:      err,
	}
}

func apiError(err error) error {
	if err == nil {
		return nil
	}
	var coded *cliError
	if errors.As(err, &coded) {
		return err
	}
	if client.IsUnauthorized(err) || client.IsForbidden(err) {
		return &cliError{
			exitCode: exitCodeAuth,
			message:  err.Error(),
			err:      err,
		}
	}
	if client.IsNotFound(err) {
		return &cliError{
			exitCode: exitCodeNotFound,
			message:  err.Error(),
			err:      err,
		}
	}
	return runtimeError(err)
}

type cliApp struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer

	url        string
	token      string
	tokenFile  string
	profile    string
	jsonOutput bool
	agentSafe  bool
	logLevel   string
	logFormat  string

	urlChanged       bool
	tokenChanged     bool
	tokenFileChanged bool
	profileChanged   bool
	agentSafeActive  bool
	agentSafeState   *agentSafeRuntimeState
	scopeProfile     *profileSelection

	logger           *slog.Logger
	httpClient       *http.Client
	root             *cobra.Command
	ctx              context.Context
	credManager      *credstore.Manager
	securityRegistry *CommandSecurityRegistry

	// Optional hooks for deterministic unit tests (nil in production).
	isTerminalWriter     func(io.Writer) bool
	credentialFileHooks  credentialFileHooks
	saveProfileStoreHook func(profileStore) error
	nowFunc              func() time.Time
	executablePathFunc   func() (string, error)
	inspectSinkFSFunc    func(string) (broker.SinkFilesystemInfo, error)
	agentSafeFS          *agentSafeFSConfig
}

func runCLI(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	app := newCLIApp(stdin, stdout, stderr)
	return app.execute(ctx, args)
}

func newCLIApp(stdin io.Reader, stdout, stderr io.Writer) *cliApp {
	return &cliApp{
		stdin:     stdin,
		stdout:    stdout,
		stderr:    stderr,
		url:       defaultServerURL,
		logLevel:  "warn",
		logFormat: "text",
	}
}

func (app *cliApp) execute(ctx context.Context, args []string) int {
	app.ctx = ctx
	root := app.newRootCommand()
	app.root = root
	root.SetArgs(args)
	root.SetIn(app.stdin)
	root.SetOut(app.stdout)
	root.SetErr(app.stderr)

	enablement, enableErr := resolveAgentSafeEnablement(root, args)
	app.agentSafeActive = enablement.active
	if enableErr != nil {
		if enablement.wantJSON {
			app.jsonOutput = true
		}
		sanitized := app.sanitizeAgentSafeError(enableErr)
		app.writeError(sanitized, sanitized.exitCode)
		return sanitized.exitCode
	}

	err := root.ExecuteContext(ctx)
	if err == nil {
		return exitCodeOK
	}

	if app.agentSafeActive {
		if enablement.wantJSON {
			app.jsonOutput = true
		}
		sanitized := app.sanitizeAgentSafeError(err)
		if !sanitized.silent && sanitized.Error() != "" {
			app.writeError(sanitized, sanitized.exitCode)
		}
		return sanitized.exitCode
	}

	var coded *cliError
	if errors.As(err, &coded) {
		if !coded.silent && coded.Error() != "" {
			app.writeError(coded, coded.exitCode)
		}
		return coded.exitCode
	}

	app.writeError(err, exitCodeUsage)
	return exitCodeUsage
}

type cliJSONError struct {
	Error     string `json:"error"`
	Code      string `json:"code,omitempty"`
	Status    int    `json:"status,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	ExitCode  int    `json:"exit_code"`
}

func buildCLIJSONError(err error, exitCode int) cliJSONError {
	payload := cliJSONError{
		Error:    err.Error(),
		ExitCode: exitCode,
	}
	var coded *cliError
	if errors.As(err, &coded) && coded.code != "" {
		payload.Code = coded.code
	}
	var apiErr *client.APIError
	if payload.Code == "" && errors.As(err, &apiErr) {
		payload.Code = apiErr.Code
		payload.Status = apiErr.StatusCode
		payload.RequestID = apiErr.RequestID
	}
	if payload.Code == "" {
		switch exitCode {
		case exitCodeUsage:
			payload.Code = "usage_error"
		case exitCodeAuth:
			payload.Code = "unauthorized"
		case exitCodeNotFound:
			payload.Code = "not_found"
		default:
			payload.Code = "failure"
		}
	}
	return payload
}

func (app *cliApp) writeError(err error, exitCode int) {
	if app.jsonOutput {
		encoder := json.NewEncoder(app.stderr)
		encoder.SetEscapeHTML(false)
		if encodeErr := encoder.Encode(buildCLIJSONError(err, exitCode)); encodeErr == nil {
			return
		}
	}
	_, _ = fmt.Fprintln(app.stderr, err.Error())
}

func (app *cliApp) annotateCommandSecurity(cmd *cobra.Command, metadata CommandSecurityMetadata) {
	if app.securityRegistry == nil {
		app.securityRegistry = newCommandSecurityRegistry()
	}
	app.securityRegistry.Register(cmd, metadata)
}

func (app *cliApp) annotateCommandAlias(cmd *cobra.Command, canonicalPath string) {
	if app.securityRegistry == nil {
		app.securityRegistry = newCommandSecurityRegistry()
	}
	app.securityRegistry.RegisterAlias(cmd, canonicalPath)
}

func (app *cliApp) newRootCommand() *cobra.Command {
	app.securityRegistry = newCommandSecurityRegistry()
	root := &cobra.Command{
		Use:   "boveda",
		Short: "Minimal self-hosted secret manager, token broker, CLI, and TUI",
		Long: "boveda — Minimal self-hosted secret manager, local token-broker daemon, CLI, and TUI.\n\n" +
			"Authenticate via flags (--url, --token, --token-file), environment variables\n" +
			"(BOVEDA_URL, BOVEDA_TOKEN, BOVEDA_TOKEN_FILE, BOVEDA_CLIENT_ID/BOVEDA_CLIENT_SECRET,\n" +
			"BOVEDA_IDENTITY_ID), or saved profiles (--profile / BOVEDA_PROFILE).\n\n" +
			"Universal Auth sessions are cached per profile and credential context in\n" +
			"token-cache.json alongside profiles.json (0600) and refreshed automatically\n" +
			"before expiry or on HTTP 401.\n\n" +
			"All command output is written strictly to stdout; diagnostics and errors go to stderr\n" +
			"(structured JSON on stderr when --json is enabled).\n" +
			"Run `boveda describe --json` for the complete machine-readable CLI schema.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			app.ctx = cmd.Context()
			app.urlChanged = cmd.Flags().Changed("url")
			app.tokenChanged = cmd.Flags().Changed("token")
			app.tokenFileChanged = cmd.Flags().Changed("token-file")
			app.profileChanged = cmd.Flags().Changed("profile")
			app.scopeProfile = nil
			if app.agentSafeActive || app.agentSafe {
				app.agentSafeActive = true
				if err := app.enforceAgentSafeDispatch(cmd); err != nil {
					return err
				}
			}
			if err := app.initLogger(cmd); err != nil {
				return err
			}
			return app.applyScopeDefaults(cmd)
		},
	}

	flags := root.PersistentFlags()
	flags.StringVar(&app.url, "url", app.url, "Boveda server URL (env: BOVEDA_URL)")
	flags.StringVar(&app.token, "token", "", "Bearer session token (env: BOVEDA_TOKEN)")
	flags.StringVar(&app.tokenFile, "token-file", "", "Path to rotating token file written by boveda agent (env: BOVEDA_TOKEN_FILE)")
	flags.StringVar(&app.profile, "profile", "", "Named auth profile (env: BOVEDA_PROFILE)")
	flags.BoolVar(&app.jsonOutput, "json", false, "Emit deterministic machine-readable JSON on stdout (and JSON errors on stderr)")
	flags.BoolVar(&app.agentSafe, "agent-safe", false, "Enable fail-closed agent-safe execution mode (env: BOVEDA_AGENT_SAFE)")
	flags.StringVar(&app.logLevel, "log-level", app.logLevel, "Structured log level on stderr (debug, info, warn, error)")
	flags.StringVar(&app.logFormat, "log-format", app.logFormat, "Structured log format on stderr (text, json)")

	root.AddCommand(
		app.newVersionCommand(),
		app.newDescribeCommand(),
		app.newDoctorCommand(),
		app.newInitCommand(),
		app.newServeCommand(),
		app.newTUICommand(),
		app.newAgentCommand(),
		app.newAuthCommand(),
		app.newProjectCommand(),
		app.newEnvCommand(),
		app.newFolderCommand(),
		app.newSecretCommand(),
		app.newIdentityCommand(),
		app.newRunCommand(),
		app.newExportCommand(),
		app.newAuditCommand(),
		app.newAdminCommand(),
		app.newImportCommand(),
		app.newWhoAmIAliasCommand(),
	)

	app.securityRegistry.Index(root)

	return root
}

func (app *cliApp) initLogger(cmd *cobra.Command) error {
	level, err := parseLogLevel(app.logLevel)
	if err != nil {
		return err
	}

	format := strings.ToLower(strings.TrimSpace(app.logFormat))
	options := &slog.HandlerOptions{Level: level}
	errorOutput := cmd.ErrOrStderr()

	var handler slog.Handler
	switch format {
	case "", "text":
		handler = slog.NewTextHandler(errorOutput, options)
	case "json":
		handler = slog.NewJSONHandler(errorOutput, options)
	default:
		return usageError("invalid --log-format %q: must be text or json", app.logFormat)
	}

	app.logger = slog.New(handler)
	return nil
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "", "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelWarn, usageError("invalid --log-level %q: must be debug, info, warn, or error", raw)
	}
}

type resolvedConnection struct {
	baseURL            string
	token              string
	tokenFile          string
	clientID           string
	clientSecret       string
	identityID         string
	audience           string
	oidcJWT            string
	profileName        string
	credentialProfile  string
	sessionOnlyProfile bool
	tokenBackend       string
}

type profileSelection struct {
	name    string
	profile *clientProfile
}

func (app *cliApp) commandContext() context.Context {
	if app.ctx != nil {
		return app.ctx
	}
	return context.Background()
}

func (app *cliApp) credentialManager(store profileStore) (*credstore.Manager, string, error) {
	if app.credManager != nil {
		return app.credManager, "override", nil
	}
	modeRaw := ""
	source := "default"
	if envMode := strings.TrimSpace(os.Getenv(envBovedaVaultBackend)); envMode != "" {
		modeRaw = envMode
		source = "env:" + envBovedaVaultBackend
	} else if storeMode := strings.TrimSpace(store.VaultBackend); storeMode != "" {
		modeRaw = storeMode
		source = "profiles.json"
	}
	mode, err := credstore.ParseMode(modeRaw)
	if err != nil {
		return nil, source, err
	}
	manager, err := app.credentialManagerForMode(mode)
	if err != nil {
		return nil, source, err
	}
	return manager, source, nil
}

func (app *cliApp) credentialManagerForMode(mode credstore.Mode) (*credstore.Manager, error) {
	if app.credManager != nil {
		return app.credManager, nil
	}
	vaultPath, err := userConfigPath(credstore.DefaultFileName)
	if err != nil {
		vaultPath = ""
	}
	return credstore.NewManager(credstore.Options{
		Mode:               mode,
		FilePath:           vaultPath,
		Passphrase:         os.Getenv(envBovedaVaultPassphrase),
		PassphraseFilePath: strings.TrimSpace(os.Getenv(envBovedaVaultPassphraseFile)),
		KeyFilePath:        strings.TrimSpace(os.Getenv(envBovedaVaultKeyFile)),
		Stdin:              app.stdin,
		Stderr:             app.stderr,
	})
}

func (app *cliApp) selectedProfile() (string, *clientProfile, error) {
	name, profile, _, err := app.selectedProfileWithStore()
	return name, profile, err
}

func (app *cliApp) selectedProfileWithStore() (string, *clientProfile, profileStore, error) {
	if app.scopeProfile != nil {
		store, err := loadProfileStore()
		if err != nil {
			store = profileStore{Profiles: make(map[string]clientProfile)}
		}
		return app.scopeProfile.name, app.scopeProfile.profile, store, nil
	}

	profileName := strings.TrimSpace(app.profile)
	explicitProfile := app.profileChanged
	if !explicitProfile {
		if envProfile := strings.TrimSpace(os.Getenv(envBovedaProfile)); envProfile != "" {
			profileName = envProfile
			explicitProfile = true
		}
	}

	var activeProfile *clientProfile
	store, err := loadProfileStore()
	if err != nil {
		if explicitProfile {
			return "", nil, store, runtimeError(err)
		}
	} else {
		if profileName == "" {
			profileName = store.DefaultProfile
		}
		if profileName != "" {
			found, exists := store.Profiles[profileName]
			if !exists {
				if explicitProfile {
					return "", nil, store, usageError("profile %q not found", profileName)
				}
			} else {
				copied := found
				activeProfile = &copied
			}
		}
	}

	return profileName, activeProfile, store, nil
}

func (app *cliApp) resolveConnectionWithOptions(resolveProfileSecrets bool) (resolvedConnection, error) {
	profileName, activeProfile, store, err := app.selectedProfileWithStore()
	if err != nil {
		return resolvedConnection{}, err
	}
	connection := resolvedConnection{
		baseURL:     defaultServerURL,
		profileName: profileName,
	}

	// URL precedence: --url flag > BOVEDA_URL env > selected profile > default.
	switch {
	case app.urlChanged && strings.TrimSpace(app.url) != "":
		connection.baseURL = strings.TrimSpace(app.url)
	case strings.TrimSpace(os.Getenv(envBovedaURL)) != "":
		connection.baseURL = strings.TrimSpace(os.Getenv(envBovedaURL))
	case activeProfile != nil && strings.TrimSpace(activeProfile.URL) != "":
		connection.baseURL = strings.TrimSpace(activeProfile.URL)
	}

	// Credential precedence: explicit flags > env vars > selected profile.
	switch {
	case app.tokenChanged && strings.TrimSpace(app.token) != "":
		connection.token = strings.TrimSpace(app.token)
	case app.tokenFileChanged && strings.TrimSpace(app.tokenFile) != "":
		connection.tokenFile = strings.TrimSpace(app.tokenFile)
	default:
		envToken := strings.TrimSpace(os.Getenv(envBovedaToken))
		envTokenFile := strings.TrimSpace(os.Getenv(envBovedaTokenFile))
		envClientID := strings.TrimSpace(os.Getenv(envBovedaClientID))
		envClientSecret := strings.TrimSpace(os.Getenv(envBovedaClientSecret))
		envIdentityID := firstNonEmpty(os.Getenv(envBovedaIdentityID), os.Getenv(envBovedaOIDCIdentityID))
		envOIDCAudience := strings.TrimSpace(os.Getenv(envBovedaOIDCAudience))
		envOIDCJWT := strings.TrimSpace(os.Getenv(envBovedaOIDCJWT))

		switch {
		case envToken != "":
			connection.token = envToken
		case envTokenFile != "":
			connection.tokenFile = envTokenFile
		case envClientID != "" || envClientSecret != "":
			if envClientID == "" || envClientSecret == "" {
				return resolvedConnection{}, usageError("universal auth requires both %s and %s", envBovedaClientID, envBovedaClientSecret)
			}
			connection.clientID = envClientID
			connection.clientSecret = envClientSecret
		case envIdentityID != "":
			connection.identityID = envIdentityID
			connection.audience = envOIDCAudience
			connection.oidcJWT = envOIDCJWT
		case activeProfile != nil && resolveProfileSecrets:
			switch {
			case activeProfile.hasToken():
				tokenValue, err := app.loadProfileToken(store, profileName, *activeProfile)
				if err != nil {
					return resolvedConnection{}, err
				}
				connection.token = tokenValue
				connection.credentialProfile = profileName
				connection.sessionOnlyProfile = activeProfile.SessionOnly
				connection.tokenBackend = strings.TrimSpace(activeProfile.TokenBackend)
			case strings.TrimSpace(activeProfile.TokenFile) != "":
				connection.tokenFile = strings.TrimSpace(activeProfile.TokenFile)
			case strings.TrimSpace(activeProfile.ClientID) != "" && activeProfile.hasClientSecret():
				secretValue, err := app.loadProfileClientSecret(store, profileName, *activeProfile)
				if err != nil {
					return resolvedConnection{}, err
				}
				connection.clientID = strings.TrimSpace(activeProfile.ClientID)
				connection.clientSecret = secretValue
				connection.credentialProfile = profileName
			case strings.TrimSpace(activeProfile.IdentityID) != "":
				connection.identityID = strings.TrimSpace(activeProfile.IdentityID)
				connection.audience = strings.TrimSpace(activeProfile.Audience)
				connection.oidcJWT = envOIDCJWT
			case activeProfile.SessionOnly:
				return resolvedConnection{}, &cliError{
					exitCode: exitCodeAuth,
					message: fmt.Sprintf(
						"profile %q has no active session token; re-authenticate with 'boveda auth enroll --session-only' or 'boveda auth profile set %s --session-only'",
						profileName,
						profileName,
					),
				}
			}
		}
	}

	return connection, nil
}

func (app *cliApp) loadProfileClientSecret(store profileStore, profileName string, profile clientProfile) (string, error) {
	if backendRaw := strings.TrimSpace(profile.ClientSecretBackend); backendRaw != "" {
		backendName, err := credstore.ParseBackendName(backendRaw)
		if err != nil {
			return "", runtimeError(fmt.Errorf("profile %q references unknown credential backend %q", profileName, backendRaw))
		}
		manager, _, err := app.credentialManager(store)
		if err != nil {
			return "", runtimeError(err)
		}
		secret, err := manager.GetFrom(app.commandContext(), backendName, credstore.ProfileClientSecretAccount(profileName))
		if err != nil {
			return "", &cliError{
				exitCode: exitCodeAuth,
				message:  fmt.Sprintf("load client secret for profile %q from %s vault: %v", profileName, backendName, err),
				err:      err,
			}
		}
		return strings.TrimSpace(secret), nil
	}
	return strings.TrimSpace(profile.ClientSecret), nil
}

func (app *cliApp) loadProfileToken(store profileStore, profileName string, profile clientProfile) (string, error) {
	now := time.Now().UTC()
	if profile.SessionOnly && profile.TokenExpiresAt != nil && !profile.TokenExpiresAt.IsZero() && !now.Before(profile.TokenExpiresAt.UTC()) {
		return "", &cliError{
			exitCode: exitCodeAuth,
			message: fmt.Sprintf(
				"session token for profile %q expired at %s; re-authenticate with 'boveda auth enroll --session-only' or 'boveda auth profile set %s --session-only'",
				profileName,
				profile.TokenExpiresAt.UTC().Format(time.RFC3339),
				profileName,
			),
		}
	}

	var tokenValue string
	if backendRaw := strings.TrimSpace(profile.TokenBackend); backendRaw != "" {
		backendName, err := credstore.ParseBackendName(backendRaw)
		if err != nil {
			return "", runtimeError(fmt.Errorf("profile %q references unknown credential backend %q", profileName, backendRaw))
		}
		manager, _, err := app.credentialManager(store)
		if err != nil {
			return "", runtimeError(err)
		}
		rawToken, err := manager.GetFrom(app.commandContext(), backendName, credstore.ProfileTokenAccount(profileName))
		if err != nil {
			return "", &cliError{
				exitCode: exitCodeAuth,
				message:  fmt.Sprintf("load token for profile %q from %s vault: %v", profileName, backendName, err),
				err:      err,
			}
		}
		tokenValue = strings.TrimSpace(rawToken)
	} else {
		tokenValue = strings.TrimSpace(profile.Token)
	}

	if profile.SessionOnly && tokenValue != "" {
		expiresAt, maxExpiresAt := parseTokenClaimsExpiry(tokenValue)
		effective := expiresAt
		if !maxExpiresAt.IsZero() && (effective.IsZero() || maxExpiresAt.Before(effective)) {
			effective = maxExpiresAt
		}
		if !effective.IsZero() && !now.Before(effective) {
			return "", &cliError{
				exitCode: exitCodeAuth,
				message: fmt.Sprintf(
					"session token for profile %q expired at %s; re-authenticate with 'boveda auth enroll --session-only' or 'boveda auth profile set %s --session-only'",
					profileName,
					effective.UTC().Format(time.RFC3339),
					profileName,
				),
			}
		}
	}

	return tokenValue, nil
}

func (app *cliApp) buildClient(requireAuth bool) (*client.Client, resolvedConnection, error) {
	return app.buildClientWithExtraOptions(requireAuth, true)
}

func (app *cliApp) buildClientWithExtraOptions(
	requireAuth, resolveProfileSecrets bool,
	extraOptions ...client.Option,
) (*client.Client, resolvedConnection, error) {
	connection, err := app.resolveConnectionWithOptions(resolveProfileSecrets)
	if err != nil {
		return nil, resolvedConnection{}, err
	}

	options := make([]client.Option, 0, 3+len(extraOptions))
	if app.agentSafeActive {
		options = append(options, client.WithHTTPClient(app.agentSafeHTTPClient()))
	} else if app.httpClient != nil {
		options = append(options, client.WithHTTPClient(app.httpClient))
	}

	hasAuth := false
	switch {
	case connection.token != "":
		options = append(options, client.WithToken(connection.token))
		hasAuth = true
	case connection.tokenFile != "":
		options = append(options, client.WithTokenFile(connection.tokenFile))
		hasAuth = true
	case connection.clientID != "" && connection.clientSecret != "":
		options = append(options, client.WithAuthenticator(app.newCachedUniversalAuthenticator(connection)))
		hasAuth = true
	case connection.identityID != "":
		if connection.oidcJWT != "" {
			options = append(options, client.WithOIDCJWT(connection.identityID, connection.oidcJWT))
		} else {
			options = append(options, client.WithGitHubOIDC(connection.identityID, connection.audience))
		}
		hasAuth = true
	}

	if requireAuth && !hasAuth {
		return nil, resolvedConnection{}, &cliError{
			exitCode: exitCodeAuth,
			message:  "no authentication configured: pass --token, --token-file, BOVEDA_* credentials, or configure a profile",
		}
	}

	options = append(options, extraOptions...)
	apiClient, err := client.New(connection.baseURL, options...)
	if err != nil {
		return nil, resolvedConnection{}, usageError("%v", err)
	}
	return apiClient, connection, nil
}

func (app *cliApp) writeJSON(cmd *cobra.Command, payload any) error {
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(payload); err != nil {
		return runtimeError(fmt.Errorf("encode json output: %w", err))
	}
	return nil
}

func newTabWriter(output io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(output, 0, 4, 2, ' ', 0)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func parseOctalFileMode(raw string, defaultMode os.FileMode) (os.FileMode, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultMode, nil
	}
	parsed, err := strconv.ParseUint(trimmed, 8, 32)
	if err != nil || parsed > 0o777 {
		return 0, usageError("invalid --mode %q: expected octal permissions such as 0600", raw)
	}
	return os.FileMode(parsed), nil
}

func refuseGitTrackedPath(filePath string, allowTracked bool) error {
	if allowTracked {
		return nil
	}
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil
	}
	directory := filepath.Dir(absPath)
	if _, statErr := os.Stat(directory); statErr != nil {
		return nil
	}
	gitCommand := exec.Command("git", "-C", directory, "ls-files", "--error-unmatch", "--", absPath)
	if err := gitCommand.Run(); err == nil {
		return &cliError{
			exitCode: exitCodeFailure,
			message:  fmt.Sprintf("refusing to write %q because it is tracked by git (pass --allow-tracked to override)", filePath),
		}
	}
	return nil
}

func writeFileAtomic(filePath string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(filePath)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		return fmt.Errorf("create directory %q: %w", directory, err)
	}

	tempFile, err := os.CreateTemp(directory, ".boveda-tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %q: %w", directory, err)
	}
	tempPath := tempFile.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tempPath)
		}
	}()

	if err := tempFile.Chmod(mode); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("set permissions on temporary file: %w", err)
	}
	if _, err := tempFile.Write(data); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Chmod(tempPath, mode); err != nil {
		return fmt.Errorf("chmod temporary file: %w", err)
	}
	if err := os.Rename(tempPath, filePath); err != nil {
		return fmt.Errorf("rename temporary file to %q: %w", filePath, err)
	}
	renamed = true
	return nil
}

func parseTimeOrDuration(raw string, now time.Time) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, nil
	}
	if duration, err := parseExtendedDuration(trimmed); err == nil {
		return now.Add(-duration).UTC(), nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if parsed, err := time.Parse(layout, trimmed); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, usageError("invalid time or duration %q (expected duration like 24h, 7d, or RFC3339 timestamp)", raw)
}

func parseExtendedDuration(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, errors.New("empty duration")
	}
	if duration, err := time.ParseDuration(trimmed); err == nil {
		if duration < 0 {
			return 0, errors.New("duration cannot be negative")
		}
		return duration, nil
	}
	if rawDays, found := strings.CutSuffix(trimmed, "d"); found {
		value, err := strconv.ParseFloat(rawDays, 64)
		if err != nil || value < 0 {
			return 0, fmt.Errorf("invalid day duration %q", raw)
		}
		return time.Duration(value * float64(24*time.Hour)), nil
	}
	if rawWeeks, found := strings.CutSuffix(trimmed, "w"); found {
		value, err := strconv.ParseFloat(rawWeeks, 64)
		if err != nil || value < 0 {
			return 0, fmt.Errorf("invalid week duration %q", raw)
		}
		return time.Duration(value * float64(7*24*time.Hour)), nil
	}
	return 0, fmt.Errorf("invalid duration %q", raw)
}

func splitCommaList(rawValues []string) []string {
	var result []string
	for _, raw := range rawValues {
		for segment := range strings.SplitSeq(raw, ",") {
			if trimmed := strings.TrimSpace(segment); trimmed != "" {
				result = append(result, trimmed)
			}
		}
	}
	return result
}

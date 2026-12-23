// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/model"
)

const (
	envBovedaAgentSafe = "BOVEDA_AGENT_SAFE"

	// Sanitized agent-safe reason codes published in docs/agent-safe-mode.md.
	reasonInvalidEnablement      = "agent_safe_invalid_enablement"
	reasonParseError             = "agent_safe_parse_error"
	reasonUsageError             = "agent_safe_usage_error"
	reasonConflictingFlags       = "agent_safe_conflicting_flags"
	reasonInlineSecretDenied     = "agent_safe_inline_secret_denied"
	reasonLiteralTokenDenied     = "agent_safe_literal_token_denied"
	reasonDebugLoggingDenied     = "agent_safe_debug_logging_denied"
	reasonForbiddenFlag          = "agent_safe_forbidden_flag"
	reasonUnclassifiedCommand    = "agent_safe_unclassified_command"
	reasonDestructiveDenied      = "agent_safe_destructive_denied"
	reasonOperationDenied        = "agent_safe_operation_denied"
	reasonInvalidServerURL       = "agent_safe_invalid_server_url"
	reasonRedirectDenied         = "agent_safe_redirect_denied"
	reasonPolicyMissing          = "agent_safe_policy_missing"
	reasonPolicyInvalid          = "agent_safe_policy_invalid"
	reasonPolicyUnreadable       = "agent_safe_policy_unreadable"
	reasonPolicyUnverifiable     = "agent_safe_policy_unverifiable"
	reasonPolicySymlink          = "agent_safe_policy_symlink"
	reasonPolicyUntrustedOwner   = "agent_safe_policy_untrusted_owner"
	reasonPolicyWritable         = "agent_safe_policy_writable"
	reasonPolicyUnsafeACL        = "agent_safe_policy_unsafe_acl"
	reasonPolicyACLUnavailable   = "agent_safe_policy_acl_unavailable"
	reasonPolicyExpired          = "agent_safe_policy_expired"
	reasonPolicyNoMatch          = "agent_safe_policy_no_match"
	reasonServerMismatch         = "agent_safe_server_mismatch"
	reasonTargetMismatch         = "agent_safe_target_mismatch"
	reasonParamsMismatch         = "agent_safe_params_mismatch"
	reasonActorMismatch          = "agent_safe_actor_mismatch"
	reasonListenerMismatch       = "agent_safe_listener_mismatch"
	reasonUntrustedPath          = "agent_safe_untrusted_path"
	reasonShellWrapperDenied     = "agent_safe_shell_wrapper_denied"
	reasonWorkingDirMismatch     = "agent_safe_working_dir_mismatch"
	reasonWorkingDirUntrusted    = "agent_safe_working_dir_untrusted"
	reasonExecutableSymlink      = "agent_safe_executable_symlink"
	reasonExecutableIntegrity    = "agent_safe_executable_integrity"
	reasonExecutableHashMismatch = "agent_safe_executable_hash_mismatch"
	reasonUnsafeEnvName          = "agent_safe_unsafe_env_name"
	reasonChildFailed            = "agent_safe_child_failed"
	reasonChildExecFailed        = "agent_safe_child_exec_failed"
	reasonAuthDenied             = "agent_safe_auth_denied"
	reasonRemoteUnauthorized     = "agent_safe_remote_unauthorized"
	reasonRemoteForbidden        = "agent_safe_remote_forbidden"
	reasonRemoteNotFound         = "agent_safe_remote_not_found"
	reasonRemoteConflict         = "agent_safe_remote_conflict"
	reasonRemoteInvalidRequest   = "agent_safe_remote_invalid_request"
	reasonRemoteError            = "agent_safe_remote_error"
	reasonExecutionFailed        = "agent_safe_execution_failed"
)

var errAgentSafeRedirectBlocked = errors.New("HTTP redirects are disabled in agent-safe mode")

// agentSafeFSConfig is an unexported test-only hook (always nil in production).
type agentSafeFSConfig struct {
	policyPath             string
	allowCurrentUserWithin string
}

type agentSafeDispatchKind int

const (
	agentSafeDispatchNone agentSafeDispatchKind = iota
	agentSafeDispatchDefaultAllow
	agentSafeDispatchException
)

type agentSafeRuntimeState struct {
	kind          agentSafeDispatchKind
	canonicalPath string
	operation     string
	resolved      ResolvedCommandSecurity
	policyLoaded  bool
	policy        agentSafePolicy
	serverURL     string
}

func newAgentSafeError(exitCode int, code, message string) error {
	return &cliError{
		exitCode:  exitCode,
		code:      code,
		message:   fmt.Sprintf("agent-safe denied (%s): %s", code, message),
		sanitized: true,
	}
}

func parseAgentSafeBool(raw string) (value bool, valid bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true":
		return true, true
	case "0", "false":
		return false, true
	default:
		return false, false
	}
}

type agentSafeEnablement struct {
	active   bool
	wantJSON bool
}

func collectNonBoolFlagNames(root *cobra.Command) (longNames map[string]struct{}, shortNames map[string]struct{}) {
	longNames = make(map[string]struct{})
	shortNames = make(map[string]struct{})
	recordSet := func(fs *pflag.FlagSet) {
		if fs == nil {
			return
		}
		fs.VisitAll(func(flag *pflag.Flag) {
			if flag.Value != nil && flag.Value.Type() != "bool" {
				longNames[flag.Name] = struct{}{}
				if flag.Shorthand != "" {
					shortNames[flag.Shorthand] = struct{}{}
				}
			}
		})
	}
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		recordSet(cmd.PersistentFlags())
		recordSet(cmd.Flags())
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	if root != nil {
		walk(root)
	}
	return longNames, shortNames
}

func resolveAgentSafeEnablement(root *cobra.Command, args []string) (agentSafeEnablement, error) {
	longValueFlags, shortValueFlags := collectNonBoolFlagNames(root)

	wantJSON := false
	cliEnabled := false
	var cliInvalid bool

	skipNext := false
	for _, arg := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "--" {
			break
		}
		if arg == "--agent-safe" {
			cliEnabled = true
			continue
		}
		if val, ok := strings.CutPrefix(arg, "--agent-safe="); ok {
			parsed, valid := parseAgentSafeBool(val)
			if !valid {
				cliInvalid = true
			} else if parsed {
				cliEnabled = true
			}
			continue
		}
		if arg == "--json" {
			wantJSON = true
			continue
		}
		if val, ok := strings.CutPrefix(arg, "--json="); ok {
			if parsed, valid := parseAgentSafeBool(val); valid {
				wantJSON = parsed
			}
			continue
		}

		if name, hasLongPrefix := strings.CutPrefix(arg, "--"); hasLongPrefix {
			if !strings.Contains(name, "=") {
				if _, takesValue := longValueFlags[name]; takesValue {
					skipNext = true
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) == 2 {
			short := arg[1:]
			if _, takesValue := shortValueFlags[short]; takesValue {
				skipNext = true
			}
		}
	}

	envEnabled := false
	if rawEnv, exists := os.LookupEnv(envBovedaAgentSafe); exists && rawEnv != "" {
		parsed, valid := parseAgentSafeBool(rawEnv)
		if !valid {
			return agentSafeEnablement{active: true, wantJSON: wantJSON},
				newAgentSafeError(exitCodeUsage, reasonInvalidEnablement, "invalid BOVEDA_AGENT_SAFE value: expected 1, 0, true, or false")
		}
		envEnabled = parsed
	}

	if cliInvalid {
		return agentSafeEnablement{active: true, wantJSON: wantJSON},
			newAgentSafeError(exitCodeUsage, reasonInvalidEnablement, "invalid --agent-safe value: expected 1, 0, true, or false")
	}

	active := envEnabled || cliEnabled
	return agentSafeEnablement{
		active:   active,
		wantJSON: wantJSON,
	}, nil
}

func (app *cliApp) sanitizeAgentSafeError(err error) *cliError {
	if err == nil {
		return nil
	}
	var coded *cliError
	if errors.As(err, &coded) && coded.sanitized {
		return coded
	}
	if errors.Is(err, errAgentSafeRedirectBlocked) {
		return newAgentSafeError(exitCodeAuth, reasonRedirectDenied, "HTTP redirect blocked in agent-safe mode").(*cliError)
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case http.StatusUnauthorized:
			return newAgentSafeError(exitCodeAuth, reasonRemoteUnauthorized, "remote server rejected authentication").(*cliError)
		case http.StatusForbidden:
			return newAgentSafeError(exitCodeAuth, reasonRemoteForbidden, "remote server denied operation").(*cliError)
		case http.StatusNotFound:
			return newAgentSafeError(exitCodeNotFound, reasonRemoteNotFound, "remote resource not found").(*cliError)
		case http.StatusConflict:
			return newAgentSafeError(exitCodeFailure, reasonRemoteConflict, "remote server rejected conflicting request").(*cliError)
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			return newAgentSafeError(exitCodeUsage, reasonRemoteInvalidRequest, "remote server rejected invalid request").(*cliError)
		default:
			return newAgentSafeError(exitCodeFailure, reasonRemoteError, "remote server request failed").(*cliError)
		}
	}
	if errors.As(err, &coded) {
		if coded.silent {
			return &cliError{
				exitCode:  coded.exitCode,
				silent:    true,
				sanitized: true,
			}
		}
		switch coded.exitCode {
		case exitCodeUsage:
			return newAgentSafeError(exitCodeUsage, reasonUsageError, "invalid command arguments or flags").(*cliError)
		case exitCodeAuth:
			return newAgentSafeError(exitCodeAuth, reasonAuthDenied, "authentication or authorization failed").(*cliError)
		case exitCodeNotFound:
			return newAgentSafeError(exitCodeNotFound, reasonRemoteNotFound, "requested resource not found").(*cliError)
		default:
			code := coded.code
			if code == "" {
				code = reasonExecutionFailed
			}
			return newAgentSafeError(coded.exitCode, code, "command execution failed").(*cliError)
		}
	}
	// Cobra or pflag parse error (unknown flag, unknown command, invalid arg syntax, etc.).
	return newAgentSafeError(exitCodeUsage, reasonParseError, "invalid command syntax or flags").(*cliError)
}

func (app *cliApp) agentSafeHTTPClient() *http.Client {
	baseTransport := http.DefaultTransport
	timeout := 30 * time.Second
	if app.httpClient != nil {
		if app.httpClient.Transport != nil {
			baseTransport = app.httpClient.Transport
		}
		if app.httpClient.Timeout > 0 {
			timeout = app.httpClient.Timeout
		}
	}
	return &http.Client{
		Transport: baseTransport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errAgentSafeRedirectBlocked
		},
	}
}

func (app *cliApp) agentSafeNow() time.Time {
	if app.nowFunc != nil {
		return app.nowFunc().UTC()
	}
	return time.Now().UTC()
}

func hasSecurityEffect(effects []SecurityEffect, target SecurityEffect) bool {
	return slices.Contains(effects, target)
}

func flagBoolEnabled(cmd *cobra.Command, name string) bool {
	flag := lookupCommandFlag(cmd, name)
	if flag == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(flag.Value.String()), "true")
}

func flagWasChanged(cmd *cobra.Command, name string) bool {
	flag := lookupCommandFlag(cmd, name)
	return flag != nil && flag.Changed
}

func (app *cliApp) rejectAgentSafePreAuthInputs(cmd *cobra.Command) error {
	// Debug logging is forbidden before logger initialization.
	if strings.EqualFold(strings.TrimSpace(app.logLevel), "debug") {
		return newAgentSafeError(exitCodeAuth, reasonDebugLoggingDenied, "debug logging is forbidden in agent-safe mode")
	}
	if _, err := parseLogLevel(app.logLevel); err != nil {
		return newAgentSafeError(exitCodeUsage, reasonUsageError, "invalid --log-level value")
	}
	switch strings.ToLower(strings.TrimSpace(app.logFormat)) {
	case "", "text", "json":
	default:
		return newAgentSafeError(exitCodeUsage, reasonUsageError, "invalid --log-format value")
	}

	// Literal bearer tokens and inline secrets in environment variables are forbidden.
	for _, envKey := range []string{envBovedaToken, envBovedaOIDCJWT, envBootstrapAdminToken} {
		if strings.TrimSpace(os.Getenv(envKey)) != "" {
			return newAgentSafeError(exitCodeAuth, reasonLiteralTokenDenied, "literal bearer tokens in environment are forbidden in agent-safe mode")
		}
	}
	for _, envKey := range []string{envBovedaClientSecret, envBovedaKEK, envBovedaVaultPassphrase} {
		if strings.TrimSpace(os.Getenv(envKey)) != "" {
			return newAgentSafeError(exitCodeAuth, reasonInlineSecretDenied, "inline secrets in environment are forbidden in agent-safe mode")
		}
	}

	// Literal tokens and inline secrets on CLI flags are forbidden before authentication.
	for _, flagName := range []string{"token", "jwt", "infisical-token"} {
		if flagWasChanged(cmd, flagName) {
			return newAgentSafeError(exitCodeAuth, reasonLiteralTokenDenied, "literal bearer tokens on CLI flags are forbidden in agent-safe mode")
		}
	}
	for _, flagName := range []string{"value", "client-secret", "new-kek"} {
		if flagWasChanged(cmd, flagName) {
			return newAgentSafeError(exitCodeAuth, reasonInlineSecretDenied, "inline secret values on CLI flags are forbidden in agent-safe mode")
		}
	}

	// Raw output, reveal, QR, --stdout, and unsafe flags are forbidden before authentication.
	for _, flagName := range []string{
		"raw",
		"reveal",
		"include-values",
		"qr",
		"stdout",
		allowUnsafeEnvironmentNamesFlag,
		"allow-tracked",
	} {
		if flagBoolEnabled(cmd, flagName) {
			return newAgentSafeError(exitCodeAuth, reasonForbiddenFlag, "unsafe output or credential-exposure flag is forbidden in agent-safe mode")
		}
	}

	return nil
}

// enforceAgentSafeDispatch is the single Cobra dispatch gate consuming #85 security metadata.
func (app *cliApp) enforceAgentSafeDispatch(cmd *cobra.Command) error {
	app.agentSafeState = nil

	if err := app.rejectAgentSafePreAuthInputs(cmd); err != nil {
		return err
	}

	resolved, err := app.securityRegistry.Resolve(cmd)
	if err != nil {
		if errors.Is(err, errSecurityModeConflict) {
			return newAgentSafeError(exitCodeUsage, reasonConflictingFlags, "conflicting CLI flags are not permitted")
		}
		return newAgentSafeError(exitCodeAuth, reasonUnclassifiedCommand, "unclassified or invalid command denied fail-closed")
	}
	if resolved.Unknown {
		return newAgentSafeError(exitCodeAuth, reasonUnclassifiedCommand, "unclassified command denied fail-closed")
	}

	if resolved.InternalCobraHelper {
		if resolved.CanonicalPath == "help" {
			app.agentSafeState = &agentSafeRuntimeState{
				kind:          agentSafeDispatchDefaultAllow,
				canonicalPath: resolved.CanonicalPath,
				resolved:      resolved,
			}
			return nil
		}
		return newAgentSafeError(exitCodeAuth, reasonOperationDenied, "command is not permitted in agent-safe mode")
	}

	// Destructive operations and service controls can NEVER be enabled in agent-safe mode.
	if hasSecurityEffect(resolved.Effects, EffectDestructive) {
		return newAgentSafeError(exitCodeAuth, reasonDestructiveDenied, "destructive operations are never permitted in agent-safe mode")
	}
	if hasSecurityEffect(resolved.Effects, EffectServiceControl) {
		return newAgentSafeError(exitCodeAuth, reasonOperationDenied, "service control commands are never permitted in agent-safe mode")
	}

	canonical := resolved.CanonicalPath

	// Run-specific pre-auth flag checks.
	if canonical == "run" {
		if flagBoolEnabled(cmd, "recursive") {
			return newAgentSafeError(exitCodeAuth, reasonForbiddenFlag, "recursive secret expansion is forbidden in agent-safe run")
		}
		if flagWasChanged(cmd, "no-inherit-env") && !flagBoolEnabled(cmd, "no-inherit-env") {
			return newAgentSafeError(exitCodeAuth, reasonForbiddenFlag, "inheriting parent environment is forbidden in agent-safe run")
		}
	}

	// Check default-allowed operations using #85 resolved security metadata.
	if isAgentSafeDefaultAllowed(cmd, resolved) {
		app.agentSafeState = &agentSafeRuntimeState{
			kind:          agentSafeDispatchDefaultAllow,
			canonicalPath: canonical,
			resolved:      resolved,
		}
		if canonical != "version" && canonical != "describe" && canonical != "doctor security" {
			if err := app.validateResolvedServerURLSafe(); err != nil {
				return err
			}
		}
		return nil
	}

	// Check protected exception categories (still verified against #85 resolved metadata!).
	exceptionOp, ok := resolveAgentSafeExceptionOperation(cmd, resolved)
	if !ok {
		return newAgentSafeError(exitCodeAuth, reasonOperationDenied, "operation is not permitted in agent-safe mode")
	}

	// Reject empty --approve-plan as usage error before policy checks.
	if flagWasChanged(cmd, "approve-plan") {
		if flag := lookupCommandFlag(cmd, "approve-plan"); flag != nil && strings.TrimSpace(flag.Value.String()) == "" {
			return newAgentSafeError(exitCodeUsage, reasonUsageError, "--approve-plan requires a non-empty plan ID")
		}
	}

	// Load and strictly verify operator-owned policy BEFORE authentication or any HTTP request.
	rawPolicy, exists, err := readAgentSafePolicyFile(app.agentSafeFS)
	if err != nil {
		return err
	}
	if !exists {
		return newAgentSafeError(exitCodeAuth, reasonPolicyMissing, "operator agent-safe policy file is not present; only metadata and previews are allowed")
	}
	policyDoc, err := decodeAndValidateAgentSafePolicy(rawPolicy)
	if err != nil {
		return err
	}

	serverURL, err := app.resolveAndValidateAgentSafeServerURL()
	if err != nil {
		return err
	}

	app.agentSafeState = &agentSafeRuntimeState{
		kind:          agentSafeDispatchException,
		canonicalPath: canonical,
		operation:     exceptionOp,
		resolved:      resolved,
		policyLoaded:  true,
		policy:        policyDoc,
		serverURL:     serverURL,
	}
	return nil
}

func isAgentSafeDefaultAllowed(cmd *cobra.Command, resolved ResolvedCommandSecurity) bool {
	if resolved.MutatesState || resolved.EmitsCredentials {
		return false
	}
	if hasSecurityEffect(resolved.Effects, EffectDestructive) ||
		hasSecurityEffect(resolved.Effects, EffectServiceControl) ||
		hasSecurityEffect(resolved.Effects, EffectChildExecution) ||
		hasSecurityEffect(resolved.Effects, EffectAccessChange) ||
		hasSecurityEffect(resolved.Effects, EffectRemoteWrite) ||
		hasSecurityEffect(resolved.Effects, EffectLocalWrite) {
		return false
	}

	switch resolved.CanonicalPath {
	case "version",
		"describe",
		"doctor security",
		"auth whoami",
		"folder list",
		"secret list",
		"secret versions",
		"identity policy check",
		"identity oidc test":
		return resolved.Risk == SecurityRiskLow &&
			!hasSecurityEffect(resolved.Effects, EffectCredentialAccess) &&
			hasSecurityEffect(resolved.Effects, EffectMetadataRead)

	case "identity apply",
		"secret delete",
		"secret rollback",
		"project delete",
		"env delete",
		"folder delete":
		return flagBoolEnabled(cmd, "dry-run") &&
			resolved.Risk == SecurityRiskLow &&
			!hasSecurityEffect(resolved.Effects, EffectCredentialAccess) &&
			hasSecurityEffect(resolved.Effects, EffectMetadataRead)

	case "secret set":
		// Supported #88 preview using --from-file or --stdin (inline --value is already denied pre-auth).
		return flagBoolEnabled(cmd, "dry-run") &&
			!flagWasChanged(cmd, "approve-plan") &&
			hasSecurityEffect(resolved.Effects, EffectMetadataRead)

	default:
		return false
	}
}

func resolveAgentSafeExceptionOperation(cmd *cobra.Command, resolved ResolvedCommandSecurity) (string, bool) {
	switch resolved.CanonicalPath {
	case "identity provision":
		if !resolved.SupportsSecureOutput || resolved.EmitsCredentials {
			return "", false
		}
		return agentSafeOpIdentityProvision, true

	case "identity secret create":
		if !resolved.SupportsSecureOutput || resolved.EmitsCredentials {
			return "", false
		}
		return agentSafeOpIdentitySecretCreate, true

	case "auth login":
		if !resolved.SupportsSecureOutput || resolved.EmitsCredentials {
			return "", false
		}
		return agentSafeOpAuthLogin, true

	case "identity apply":
		if resolved.EmitsCredentials || !flagWasChanged(cmd, "approve-plan") || flagBoolEnabled(cmd, "dry-run") {
			return "", false
		}
		return agentSafeOpIdentityApply, true

	case "secret set":
		if resolved.EmitsCredentials || !flagWasChanged(cmd, "approve-plan") || flagBoolEnabled(cmd, "dry-run") {
			return "", false
		}
		return agentSafeOpSecretPut, true

	case "secret rollback":
		if resolved.EmitsCredentials || !flagWasChanged(cmd, "approve-plan") || flagBoolEnabled(cmd, "dry-run") {
			return "", false
		}
		return agentSafeOpSecretRollback, true

	case "run":
		if !hasSecurityEffect(resolved.Effects, EffectChildExecution) {
			return "", false
		}
		return agentSafeOpRun, true

	default:
		return "", false
	}
}

func (app *cliApp) validateResolvedServerURLSafe() error {
	_, err := app.resolveAndValidateAgentSafeServerURL()
	return err
}

func (app *cliApp) resolveAndValidateAgentSafeServerURL() (string, error) {
	connection, err := app.resolveConnectionWithOptions(false)
	if err != nil {
		return "", err
	}
	normalized, err := normalizeAgentSafeServerURL(connection.baseURL)
	if err != nil {
		return "", newAgentSafeError(exitCodeUsage, reasonInvalidServerURL, "server URL must be a valid http or https URL without credentials, query, or fragment")
	}
	return normalized, nil
}

func (app *cliApp) requireAgentSafeExceptionState(expectedOp string) (*agentSafeRuntimeState, error) {
	state := app.agentSafeState
	if state == nil || state.kind != agentSafeDispatchException || !state.policyLoaded || state.operation != expectedOp {
		return nil, newAgentSafeError(exitCodeAuth, reasonOperationDenied, "operation is not authorized in agent-safe mode")
	}
	return state, nil
}

func (app *cliApp) precheckAgentSafePolicy(req agentSafeMatchRequest) error {
	state, err := app.requireAgentSafeExceptionState(req.Operation)
	if err != nil {
		return err
	}
	req.Server = state.serverURL
	req.Now = app.agentSafeNow()
	req.Identity = ""
	req.Listener = ""
	_, err = matchAgentSafePolicy(state.policy, req)
	return err
}

func (app *cliApp) checkAgentSafeExceptionNotExpired(exception agentSafeException) error {
	if exception.ExpiresAt == nil || !app.agentSafeNow().Before(exception.ExpiresAt.UTC()) {
		return newAgentSafeError(exitCodeAuth, reasonPolicyExpired, "matching operator policy exception has expired")
	}
	return nil
}

// buildPinnedAgentSafeClient resolves the caller's bearer token once and returns an SDK
// client pinned to that exact static bearer token (no token-file re-reads, no automatic
// credential rotation, no HTTP redirects, max 1 attempt) so WhoAmI and the subsequent
// protected operation are guaranteed to execute under the identical authenticated actor.
func (app *cliApp) buildPinnedAgentSafeClient(ctx context.Context) (*client.Client, resolvedConnection, string, error) {
	connection, err := app.resolveConnectionWithOptions(true)
	if err != nil {
		return nil, resolvedConnection{}, "", err
	}
	resolvedServerURL, err := normalizeAgentSafeServerURL(connection.baseURL)
	if err != nil {
		return nil, resolvedConnection{}, "", newAgentSafeError(exitCodeUsage, reasonInvalidServerURL, "server URL must be a valid http or https URL without credentials, query, or fragment")
	}
	connection.baseURL = resolvedServerURL

	httpClient := app.agentSafeHTTPClient()
	var pinnedToken string
	switch {
	case connection.token != "":
		pinnedToken = strings.TrimSpace(connection.token)
	case connection.tokenFile != "":
		rawToken, readErr := os.ReadFile(connection.tokenFile)
		if readErr != nil {
			return nil, resolvedConnection{}, "", newAgentSafeError(exitCodeAuth, reasonAuthDenied, "token file could not be read")
		}
		pinnedToken = strings.TrimSpace(string(rawToken))
		if pinnedToken == "" {
			return nil, resolvedConnection{}, "", newAgentSafeError(exitCodeAuth, reasonAuthDenied, "token file is empty")
		}
	case connection.clientID != "" && connection.clientSecret != "":
		authenticator := app.newCachedUniversalAuthenticator(connection)
		baseClient, clientErr := client.New(resolvedServerURL, client.WithHTTPClient(httpClient), client.WithMaxAttempts(1))
		if clientErr != nil {
			return nil, resolvedConnection{}, "", newAgentSafeError(exitCodeUsage, reasonInvalidServerURL, "invalid server URL configuration")
		}
		tok, tokErr := authenticator.Authenticate(ctx, baseClient)
		if tokErr != nil {
			return nil, resolvedConnection{}, "", apiError(tokErr)
		}
		pinnedToken = strings.TrimSpace(tok)
	case connection.identityID != "":
		baseClient, clientErr := client.New(resolvedServerURL, client.WithHTTPClient(httpClient), client.WithMaxAttempts(1))
		if clientErr != nil {
			return nil, resolvedConnection{}, "", newAgentSafeError(exitCodeUsage, reasonInvalidServerURL, "invalid server URL configuration")
		}
		jwtToken, jwtErr := fetchGitHubOIDCToken(ctx, httpClient, firstNonEmpty(connection.audience, resolvedServerURL))
		if jwtErr != nil {
			return nil, resolvedConnection{}, "", newAgentSafeError(exitCodeAuth, reasonAuthDenied, "OIDC authentication failed")
		}
		tokResp, loginErr := baseClient.LoginOIDC(ctx, connection.identityID, jwtToken)
		if loginErr != nil {
			return nil, resolvedConnection{}, "", apiError(loginErr)
		}
		pinnedToken = strings.TrimSpace(tokResp.AccessToken)
	default:
		return nil, resolvedConnection{}, "", newAgentSafeError(exitCodeAuth, reasonAuthDenied, "no authentication configured")
	}

	if pinnedToken == "" {
		return nil, resolvedConnection{}, "", newAgentSafeError(exitCodeAuth, reasonAuthDenied, "empty authentication token")
	}

	pinnedClient, err := client.New(
		resolvedServerURL,
		client.WithHTTPClient(httpClient),
		client.WithMaxAttempts(1),
		client.WithToken(pinnedToken),
	)
	if err != nil {
		return nil, resolvedConnection{}, "", newAgentSafeError(exitCodeUsage, reasonInvalidServerURL, "invalid server URL configuration")
	}
	return pinnedClient, connection, resolvedServerURL, nil
}

func (app *cliApp) verifyAgentSafeWhoAmIAndAuthorize(
	ctx context.Context,
	apiClient *client.Client,
	req agentSafeMatchRequest,
) (agentSafeException, error) {
	state, err := app.requireAgentSafeExceptionState(req.Operation)
	if err != nil {
		return agentSafeException{}, err
	}
	req.Server = state.serverURL
	req.Now = app.agentSafeNow()

	// Pre-auth candidate check: reject mismatched target/params/server/expiry BEFORE calling WhoAmI.
	preReq := req
	preReq.Identity = ""
	preReq.Listener = ""
	preReq.RequireIdentity = false
	preReq.RequireListener = false
	if _, err := matchAgentSafePolicy(state.policy, preReq); err != nil {
		return agentSafeException{}, err
	}

	who, err := apiClient.WhoAmI(ctx)
	if err != nil {
		return agentSafeException{}, apiError(err)
	}

	// Refresh timestamp after WhoAmI and enforce mandatory verified identity & listener bindings.
	req.Now = app.agentSafeNow()
	req.Identity = strings.TrimSpace(who.IdentityID)
	req.Listener = strings.ToLower(strings.TrimSpace(who.Listener))
	req.RequireIdentity = true
	req.RequireListener = true
	matched, err := matchAgentSafePolicy(state.policy, req)
	if err != nil {
		return agentSafeException{}, err
	}
	return matched[0], nil
}

func (app *cliApp) authorizeAgentSafePlanApply(
	ctx context.Context,
	apiClient *client.Client,
	operation string,
	target string,
	planID string,
) (agentSafeException, error) {
	return app.verifyAgentSafeWhoAmIAndAuthorize(ctx, apiClient, agentSafeMatchRequest{
		Operation: operation,
		Target:    target,
		PlanID:    strings.TrimSpace(planID),
	})
}

func (app *cliApp) authorizeAgentSafeProvision(
	ctx context.Context,
	apiClient *client.Client,
	destination credentialDestination,
	params agentSafeProvisionParams,
) (agentSafeException, error) {
	destCopy := destination
	paramsCopy := params
	return app.verifyAgentSafeWhoAmIAndAuthorize(ctx, apiClient, agentSafeMatchRequest{
		Operation:       agentSafeOpIdentityProvision,
		Target:          canonicalIdentityTarget(params.ID, params.Name),
		Destination:     &destCopy,
		ProvisionParams: &paramsCopy,
	})
}

func (app *cliApp) authorizeAgentSafeSecretCreate(
	ctx context.Context,
	apiClient *client.Client,
	identityID string,
	destination credentialDestination,
	params agentSafeSecretCreateParams,
) (agentSafeException, error) {
	destCopy := destination
	paramsCopy := params
	return app.verifyAgentSafeWhoAmIAndAuthorize(ctx, apiClient, agentSafeMatchRequest{
		Operation:    agentSafeOpIdentitySecretCreate,
		Target:       "identity/" + strings.TrimSpace(identityID),
		Destination:  &destCopy,
		SecretCreate: &paramsCopy,
	})
}

func (app *cliApp) authorizeAgentSafeLoginPre(
	ctx context.Context,
	healthClient *client.Client,
	destination credentialDestination,
	params agentSafeLoginParams,
) (agentSafeException, error) {
	state, err := app.requireAgentSafeExceptionState(agentSafeOpAuthLogin)
	if err != nil {
		return agentSafeException{}, err
	}

	subjectID := params.ClientID
	if params.AuthMethod == "oidc" {
		subjectID = params.IdentityID
	}
	destCopy := destination
	paramsCopy := params
	req := agentSafeMatchRequest{
		Server:          state.serverURL,
		Identity:        strings.TrimSpace(subjectID),
		RequireIdentity: true,
		Operation:       agentSafeOpAuthLogin,
		Target:          "identity/" + strings.TrimSpace(subjectID),
		Now:             app.agentSafeNow(),
		Destination:     &destCopy,
		LoginParams:     &paramsCopy,
	}

	// Pre-network candidate check (server, identity, target, destination, login parameters, expiry).
	if _, err := matchAgentSafePolicy(state.policy, req); err != nil {
		return agentSafeException{}, err
	}

	// Verify active listener via unauthenticated GET /v1/healthz BEFORE submitting credentials.
	health, err := healthClient.Health(ctx)
	if err != nil {
		return agentSafeException{}, apiError(err)
	}
	req.Now = app.agentSafeNow()
	req.Listener = strings.ToLower(strings.TrimSpace(health.Listener))
	req.RequireListener = true
	matched, err := matchAgentSafePolicy(state.policy, req)
	if err != nil {
		return agentSafeException{}, err
	}
	return matched[0], nil
}

func (app *cliApp) executeAgentSafeRun(
	cmd *cobra.Command,
	project string,
	env string,
	folderPath string,
	prefix string,
	args []string,
) error {
	state, err := app.requireAgentSafeExceptionState(agentSafeOpRun)
	if err != nil {
		return err
	}

	if strings.TrimSpace(project) == "" || strings.TrimSpace(env) == "" {
		return newAgentSafeError(exitCodeUsage, reasonUsageError, "--project and --env are required")
	}
	if len(args) == 0 {
		return newAgentSafeError(exitCodeUsage, reasonUsageError, "consumer executable is required")
	}

	execPath, err := validateAbsoluteCleanPolicyPath(args[0])
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "consumer executable must be an absolute clean path")
	}
	if isForbiddenShellWrapper(execPath) {
		return newAgentSafeError(exitCodeAuth, reasonShellWrapperDenied, "shell wrappers are forbidden in agent-safe run")
	}

	normPath, err := model.NormalizeFolderPath(folderPath)
	if err != nil {
		return newAgentSafeError(exitCodeUsage, reasonUsageError, "invalid folder path")
	}

	runParams := agentSafeRunParams{
		Executable: execPath,
		Args:       slices.Clone(args[1:]),
		Project:    strings.TrimSpace(project),
		Env:        strings.TrimSpace(env),
		Path:       normPath,
		Prefix:     prefix,
	}
	req := agentSafeMatchRequest{
		Server:    state.serverURL,
		Operation: agentSafeOpRun,
		Target:    canonicalFolderTarget(runParams.Project, runParams.Env, runParams.Path),
		Now:       app.agentSafeNow(),
		RunParams: &runParams,
	}

	// 1. Validate policy candidate match BEFORE any network call or secret fetch.
	candidates, err := matchAgentSafePolicy(state.policy, req)
	if err != nil {
		return err
	}

	// 2. Validate working directory and executable integrity (including SHA-256) BEFORE any network call!
	var (
		verifiedExec *verifiedAgentSafeExecutable
		verifiedDir  string
		matchingExec []agentSafeException
		lastExecErr  error
	)
	for _, candidate := range candidates {
		if err := verifyAgentSafeWorkingDir(candidate.Run.WorkingDir, app.agentSafeFS); err != nil {
			lastExecErr = err
			continue
		}
		opened, err := openVerifiedAgentSafeExecutable(candidate.Run.Executable, candidate.Run.SHA256, app.agentSafeFS)
		if err != nil {
			lastExecErr = err
			continue
		}
		if verifiedExec == nil {
			verifiedExec = opened
			verifiedDir = candidate.Run.WorkingDir
		} else {
			opened.Close()
		}
		matchingExec = append(matchingExec, candidate)
	}
	if verifiedExec == nil {
		if lastExecErr != nil {
			return lastExecErr
		}
		return newAgentSafeError(exitCodeAuth, reasonExecutableIntegrity, "approved executable failed verification")
	}
	defer verifiedExec.Close()

	// 3. Pin caller credential once and verify identity & listener via WhoAmI BEFORE fetching secrets!
	apiClient, _, _, err := app.buildPinnedAgentSafeClient(cmd.Context())
	if err != nil {
		return err
	}
	who, err := apiClient.WhoAmI(cmd.Context())
	if err != nil {
		return apiError(err)
	}

	req.Now = app.agentSafeNow()
	req.Identity = strings.TrimSpace(who.IdentityID)
	req.Listener = strings.ToLower(strings.TrimSpace(who.Listener))
	req.RequireIdentity = true
	req.RequireListener = true
	filteredPolicy := agentSafePolicy{
		SchemaVersion: state.policy.SchemaVersion,
		Exceptions:    matchingExec,
	}
	matchedRun, err := matchAgentSafePolicy(filteredPolicy, req)
	if err != nil {
		return err
	}

	// 4. Only after full policy, integrity, actor, and listener verification, fetch secrets (non-recursive).
	listed, err := apiClient.ListSecrets(cmd.Context(), runParams.Project, runParams.Env, runParams.Path, false, true)
	if err != nil {
		return apiError(err)
	}

	// Re-verify exception has not expired after fetching secrets and before spawning the consumer.
	if err := app.checkAgentSafeExceptionNotExpired(matchedRun[0]); err != nil {
		return err
	}

	secrets := slices.Clone(listed.Secrets)
	slices.SortFunc(secrets, func(left, right clientSecretItem) int {
		if byPath := cmp.Compare(left.Path, right.Path); byPath != 0 {
			return byPath
		}
		return cmp.Compare(left.Name, right.Name)
	})

	injected := make(map[string]string, len(secrets))
	injectedKeys := make([]string, 0, len(secrets))
	for _, item := range secrets {
		rawBytes, decodeErr := item.RawBytes()
		if decodeErr != nil {
			return newAgentSafeError(exitCodeFailure, reasonExecutionFailed, "failed to decode secret payload")
		}
		envKey := runParams.Prefix + item.Name
		if _, duplicate := injected[envKey]; duplicate {
			return newAgentSafeError(exitCodeFailure, reasonUnsafeEnvName, "duplicate injected environment variable name")
		}
		injected[envKey] = string(rawBytes)
		injectedKeys = append(injectedKeys, envKey)
	}
	if err := validateEnvironmentKeys(injectedKeys, false); err != nil {
		return newAgentSafeError(exitCodeAuth, reasonUnsafeEnvName, "unsafe environment variable name denied in agent-safe run")
	}

	// Build strictly clean non-nil environment without inheriting parent process environment
	// (Go os/exec treats nil Env as inheriting parent env, so empty folders must pass []string{}).
	childEnv := buildChildEnvironment(true, injected)
	if childEnv == nil {
		childEnv = []string{}
	}

	// Re-verify executable integrity right before execution.
	if err := verifiedExec.reverifyBeforeExec(); err != nil {
		return err
	}

	// Suppress child stdin/stdout/stderr completely (os/exec attaches nil streams to os.DevNull).
	child := exec.CommandContext(cmd.Context(), verifiedExec.path, runParams.Args...)
	child.Dir = verifiedDir
	child.Env = childEnv
	child.Stdin = nil
	child.Stdout = nil
	child.Stderr = nil

	if err := child.Start(); err != nil {
		return newAgentSafeError(exitCodeFailure, reasonChildExecFailed, "failed to start approved consumer executable")
	}
	// Release the open integrity handle once child has started (especially important on Windows).
	verifiedExec.Close()

	if err := child.Wait(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code := exitErr.ExitCode()
			if code <= 0 {
				code = exitCodeFailure
			}
			return newAgentSafeError(code, reasonChildFailed, fmt.Sprintf("approved consumer exited with status %d", code))
		}
		return newAgentSafeError(exitCodeFailure, reasonChildExecFailed, "approved consumer execution failed")
	}

	if app.jsonOutput {
		return app.writeJSON(cmd, map[string]any{
			"status":    "ok",
			"exit_code": exitCodeOK,
		})
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Approved consumer exited with status 0")
	return nil
}

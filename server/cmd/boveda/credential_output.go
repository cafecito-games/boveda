// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/credstore"
)

type credentialDestinationKind string

const (
	credentialDestinationFile    credentialDestinationKind = "file"
	credentialDestinationProfile credentialDestinationKind = "profile"
	credentialDestinationStdout  credentialDestinationKind = "stdout"
	credentialDestinationQR      credentialDestinationKind = "qr"
	credentialDestinationRaw     credentialDestinationKind = "raw"

	annotationCredentialOutputSpec = "boveda.credential_output_spec"

	compensationTimeout = 10 * time.Second
)

type credentialOutputSpec struct {
	commandLabel string
	allowQR      bool
	allowRaw     bool
}

type credentialOutputOptions struct {
	outFile     string
	saveProfile string
	stdout      bool
	qr          bool
	raw         bool
}

type credentialDestination struct {
	kind        credentialDestinationKind
	outFile     string
	saveProfile string
}

type credentialFileHooks struct {
	writeErr      error
	syncErr       error
	beforePublish func(targetPath string) error
}

type credentialReceipt struct {
	CredentialSaved bool                      `json:"credential_saved"`
	DestinationKind credentialDestinationKind `json:"destination_kind"`
	Path            string                    `json:"path,omitempty"`
	Profile         string                    `json:"profile,omitempty"`
	VaultBackend    string                    `json:"vault_backend,omitempty"`
	URL             string                    `json:"url,omitempty"`
	IdentityID      string                    `json:"identity_id,omitempty"`
	SecretID        string                    `json:"secret_id,omitempty"`
	ExpiresAt       *time.Time                `json:"expires_at,omitempty"`
}

type credentialOutputDescribeInfo struct {
	ProtectedModes    []string
	SensitiveModes    []string
	TerminalOnlyModes []string
}

func registerCredentialOutputFlags(cmd *cobra.Command, spec credentialOutputSpec, opts *credentialOutputOptions) {
	flags := cmd.Flags()
	flags.StringVar(&opts.outFile, "out-file", "", "Write issued credential atomically to a new 0600 file in a private directory (no overwrite; prints metadata receipt only)")
	flags.StringVar(&opts.saveProfile, "save-profile", "", "Save issued credential to a new local client profile in the credential vault (prints metadata receipt only)")
	flags.BoolVar(&opts.stdout, "stdout", false, "Explicitly print the sensitive credential payload to stdout (sensitive output mode)")

	if cmd.Annotations == nil {
		cmd.Annotations = make(map[string]string)
	}
	specTokens := []string{"protected:out-file,save-profile"}
	sensitive := []string{"stdout"}
	if spec.allowQR {
		sensitive = append(sensitive, "qr")
		specTokens = append(specTokens, "terminal:qr")
	}
	if spec.allowRaw {
		sensitive = append(sensitive, "raw")
	}
	specTokens = append(specTokens, "sensitive:"+strings.Join(sensitive, ","))
	cmd.Annotations[annotationCredentialOutputSpec] = strings.Join(specTokens, ";")
}

func credentialOutputDescribeInfoForCommand(cmd *cobra.Command) *credentialOutputDescribeInfo {
	if cmd == nil || cmd.Annotations == nil {
		return nil
	}
	raw, exists := cmd.Annotations[annotationCredentialOutputSpec]
	if !exists || strings.TrimSpace(raw) == "" {
		return nil
	}
	info := &credentialOutputDescribeInfo{}
	for part := range strings.SplitSeq(raw, ";") {
		key, value, ok := strings.Cut(part, ":")
		if !ok || value == "" {
			continue
		}
		items := strings.Split(value, ",")
		switch key {
		case "protected":
			info.ProtectedModes = items
		case "sensitive":
			info.SensitiveModes = items
		case "terminal":
			info.TerminalOnlyModes = items
		}
	}
	return info
}

func (app *cliApp) isTerminalOutput(writer io.Writer) bool {
	if app.isTerminalWriter != nil {
		return app.isTerminalWriter(writer)
	}
	file, ok := writer.(*os.File)
	if !ok || file == nil {
		return false
	}
	return credstore.IsTerminalFile(file)
}

func (app *cliApp) resolveCredentialDestination(
	cmd *cobra.Command,
	spec credentialOutputSpec,
	opts credentialOutputOptions,
) (credentialDestination, error) {
	flags := cmd.Flags()
	outFileSet := flags.Changed("out-file") || strings.TrimSpace(opts.outFile) != ""
	saveProfileSet := flags.Changed("save-profile") || strings.TrimSpace(opts.saveProfile) != ""
	stdoutSet := opts.stdout
	qrSet := spec.allowQR && opts.qr
	rawSet := spec.allowRaw && opts.raw

	var chosen []string
	if outFileSet {
		chosen = append(chosen, "--out-file")
	}
	if saveProfileSet {
		chosen = append(chosen, "--save-profile")
	}
	if stdoutSet {
		chosen = append(chosen, "--stdout")
	}
	if qrSet {
		chosen = append(chosen, "--qr")
	}
	if rawSet {
		chosen = append(chosen, "--raw")
	}

	if len(chosen) == 0 {
		supported := "--out-file <path>, --save-profile <name>, or explicit --stdout"
		if spec.allowQR {
			supported = "--out-file <path>, --save-profile <name>, --qr (terminal-only), or explicit --stdout"
		} else if spec.allowRaw {
			supported = "--out-file <path>, --save-profile <name>, --raw, or explicit --stdout"
		}
		return credentialDestination{}, usageError(
			"credential output destination is required for %s: specify one of %s (--json controls formatting only and does not enable stdout output)",
			spec.commandLabel,
			supported,
		)
	}
	if len(chosen) > 1 {
		return credentialDestination{}, usageError(
			"conflicting output destinations (%s): specify exactly one destination",
			strings.Join(chosen, ", "),
		)
	}

	switch {
	case outFileSet:
		validatedPath, err := validateCredentialOutFileSyntax(opts.outFile)
		if err != nil {
			return credentialDestination{}, err
		}
		return credentialDestination{
			kind:    credentialDestinationFile,
			outFile: validatedPath,
		}, nil

	case saveProfileSet:
		validatedProfile, err := validateCredentialProfileName(opts.saveProfile)
		if err != nil {
			return credentialDestination{}, err
		}
		return credentialDestination{
			kind:        credentialDestinationProfile,
			saveProfile: validatedProfile,
		}, nil

	case qrSet:
		if app.jsonOutput {
			return credentialDestination{}, usageError("--qr and --json cannot be combined")
		}
		if !app.isTerminalOutput(cmd.OutOrStdout()) {
			return credentialDestination{}, usageError("--qr requires an interactive terminal on stdout; refusing redirected output (use --out-file or --save-profile instead)")
		}
		return credentialDestination{kind: credentialDestinationQR}, nil

	case rawSet:
		if app.jsonOutput {
			return credentialDestination{}, usageError("--raw and --json cannot be combined")
		}
		return credentialDestination{kind: credentialDestinationRaw}, nil

	default:
		return credentialDestination{kind: credentialDestinationStdout}, nil
	}
}

func validateCredentialOutFileSyntax(rawPath string) (string, error) {
	if strings.ContainsRune(rawPath, '\x00') {
		return "", usageError("invalid --out-file: path must not contain NUL bytes")
	}
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", usageError("--out-file path cannot be empty")
	}
	if trimmed == "-" {
		return "", usageError("invalid --out-file \"-\": pass --stdout explicitly to print credentials to stdout")
	}
	if strings.HasSuffix(trimmed, string(os.PathSeparator)) || strings.HasSuffix(trimmed, "/") {
		return "", usageError("invalid --out-file %q: path must name a file, not a directory", rawPath)
	}
	base := filepath.Base(trimmed)
	if base == "" || base == "." || base == ".." {
		return "", usageError("invalid --out-file %q: path must name a regular file", rawPath)
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", usageError("invalid --out-file %q: %v", rawPath, err)
	}
	return absPath, nil
}

func validateProtectedServerURL(rawURL string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", usageError("server URL must be a valid http or https URL without embedded userinfo credentials")
	}
	if parsed.User != nil {
		return "", usageError("server URL must not contain embedded userinfo credentials")
	}
	return trimmed, nil
}

func (app *cliApp) buildCredentialIssuanceClients(
	requireAuth, resolveProfileSecrets bool,
) (*client.Client, *client.Client, resolvedConnection, string, error) {
	if app.agentSafeActive && requireAuth {
		pinnedClient, connection, resolvedServerURL, err := app.buildPinnedAgentSafeClient(app.commandContext())
		if err != nil {
			return nil, nil, resolvedConnection{}, "", err
		}
		return pinnedClient, pinnedClient, connection, resolvedServerURL, nil
	}

	connection, err := app.resolveConnectionWithOptions(resolveProfileSecrets)
	if err != nil {
		return nil, nil, resolvedConnection{}, "", err
	}
	resolvedServerURL, err := validateProtectedServerURL(connection.baseURL)
	if err != nil {
		return nil, nil, resolvedConnection{}, "", err
	}
	connection.baseURL = resolvedServerURL

	baseOptions := make([]client.Option, 0, 4)
	if app.agentSafeActive {
		baseOptions = append(baseOptions, client.WithHTTPClient(app.agentSafeHTTPClient()))
	} else if app.httpClient != nil {
		baseOptions = append(baseOptions, client.WithHTTPClient(app.httpClient))
	}

	hasAuth := false
	switch {
	case connection.token != "":
		baseOptions = append(baseOptions, client.WithToken(connection.token))
		hasAuth = true
	case connection.tokenFile != "":
		baseOptions = append(baseOptions, client.WithTokenFile(connection.tokenFile))
		hasAuth = true
	case connection.clientID != "" && connection.clientSecret != "":
		baseOptions = append(baseOptions, client.WithAuthenticator(app.newCachedUniversalAuthenticator(connection)))
		hasAuth = true
	case connection.identityID != "":
		if connection.oidcJWT != "" {
			baseOptions = append(baseOptions, client.WithOIDCJWT(connection.identityID, connection.oidcJWT))
		} else {
			baseOptions = append(baseOptions, client.WithGitHubOIDC(connection.identityID, connection.audience))
		}
		hasAuth = true
	}

	if requireAuth && !hasAuth {
		return nil, nil, resolvedConnection{}, "", &cliError{
			exitCode: exitCodeAuth,
			message:  "no authentication configured: pass --token, --token-file, BOVEDA_* credentials, or configure a profile",
		}
	}

	apiClient, err := client.New(resolvedServerURL, baseOptions...)
	if err != nil {
		return nil, nil, resolvedConnection{}, "", usageError("invalid server URL configuration")
	}

	issuanceOptions := append(slices.Clone(baseOptions), client.WithMaxAttempts(1))
	issuanceClient, err := client.New(resolvedServerURL, issuanceOptions...)
	if err != nil {
		return nil, nil, resolvedConnection{}, "", usageError("invalid server URL configuration")
	}
	return apiClient, issuanceClient, connection, resolvedServerURL, nil
}

func validateCredentialProfileName(rawName string) (string, error) {
	trimmed := strings.TrimSpace(rawName)
	if trimmed == "" {
		return "", usageError("--save-profile name cannot be empty")
	}
	if trimmed != rawName {
		return "", usageError("invalid --save-profile %q: profile name must not have leading or trailing whitespace", rawName)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", usageError("invalid --save-profile %q: profile name must not contain control characters", rawName)
		}
	}
	return trimmed, nil
}

func (app *cliApp) preflightCredentialDestination(ctx context.Context, destination credentialDestination) error {
	switch destination.kind {
	case credentialDestinationFile:
		if _, err := preflightProtectedCredentialFile(destination.outFile); err != nil {
			return runtimeError(err)
		}
		return nil

	case credentialDestinationProfile:
		store, err := loadProfileStore()
		if err != nil {
			return runtimeError(err)
		}
		if _, exists := store.Profiles[destination.saveProfile]; exists {
			return runtimeError(fmt.Errorf("profile %q already exists; refusing to overwrite existing credentials", destination.saveProfile))
		}
		manager, _, err := app.credentialManager(store)
		if err != nil {
			return usageError("%v", err)
		}
		if _, err := manager.PreflightWrite(ctx); err != nil {
			return vaultActionError(err)
		}
		return nil

	default:
		return nil
	}
}

func (app *cliApp) writeCredentialReceipt(cmd *cobra.Command, receipt credentialReceipt) error {
	receipt.CredentialSaved = true
	if receipt.ExpiresAt != nil && !receipt.ExpiresAt.IsZero() {
		utc := receipt.ExpiresAt.UTC()
		receipt.ExpiresAt = &utc
	} else {
		receipt.ExpiresAt = nil
	}

	if app.jsonOutput {
		return app.writeJSON(cmd, receipt)
	}

	output := cmd.OutOrStdout()
	switch receipt.DestinationKind {
	case credentialDestinationFile:
		_, _ = fmt.Fprintf(output, "Credential saved to file: %s\n", receipt.Path)
	case credentialDestinationProfile:
		if receipt.VaultBackend != "" {
			_, _ = fmt.Fprintf(output, "Credential saved to profile: %s (vault: %s)\n", receipt.Profile, receipt.VaultBackend)
		} else {
			_, _ = fmt.Fprintf(output, "Credential saved to profile: %s\n", receipt.Profile)
		}
	default:
		_, _ = fmt.Fprintf(output, "Credential saved (%s)\n", receipt.DestinationKind)
	}
	if receipt.IdentityID != "" {
		_, _ = fmt.Fprintf(output, "Identity ID: %s\n", receipt.IdentityID)
	}
	if receipt.SecretID != "" {
		_, _ = fmt.Fprintf(output, "Secret ID:   %s\n", receipt.SecretID)
	}
	if receipt.URL != "" {
		_, _ = fmt.Fprintf(output, "URL:         %s\n", receipt.URL)
	}
	if receipt.ExpiresAt != nil {
		_, _ = fmt.Fprintf(output, "Expires At:  %s\n", receipt.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func (app *cliApp) deliverCredentialToFile(
	destination credentialDestination,
	payload []byte,
	secretsToRedact ...string,
) (string, error) {
	publishedPath, err := publishProtectedCredentialFile(destination.outFile, payload, app.credentialFileHooks)
	if err != nil {
		return "", sanitizeSecretError(err, secretsToRedact...)
	}
	return publishedPath, nil
}

type profileSecretKind string

const (
	profileSecretKindClientSecret profileSecretKind = "client_secret"
	profileSecretKindToken        profileSecretKind = "token"
)

func (app *cliApp) deliverCredentialToNewProfile(
	ctx context.Context,
	profileName string,
	secretKind profileSecretKind,
	secretValue string,
	buildEntry func(backendName credstore.BackendName) clientProfile,
) (credstore.BackendName, error) {
	storePath, err := userConfigPath("profiles.json")
	if err != nil {
		return "", err
	}

	unlock, err := lockProfileStoreFile(storePath)
	if err != nil {
		return "", fmt.Errorf("lock profile store: %w", err)
	}
	defer unlock()

	store, err := loadProfileStore()
	if err != nil {
		return "", err
	}
	if _, exists := store.Profiles[profileName]; exists {
		return "", fmt.Errorf("profile %q already exists; refusing to overwrite existing credentials", profileName)
	}

	manager, _, err := app.credentialManager(store)
	if err != nil {
		return "", err
	}
	activeBackend, err := manager.PreflightWrite(ctx)
	if err != nil {
		return "", sanitizeSecretError(err, secretValue)
	}
	backendName := activeBackend.Name()

	var account string
	switch secretKind {
	case profileSecretKindClientSecret:
		account = credstore.ProfileClientSecretAccount(profileName)
	case profileSecretKindToken:
		account = credstore.ProfileTokenAccount(profileName)
	default:
		return "", fmt.Errorf("unsupported credential secret kind %q", secretKind)
	}

	if err := manager.SetIn(ctx, backendName, account, secretValue); err != nil {
		return "", sanitizeSecretError(err, secretValue)
	}

	entry := buildEntry(backendName)
	entry.Name = profileName
	store.Profiles[profileName] = entry
	if store.DefaultProfile == "" {
		store.DefaultProfile = profileName
	}

	saveFunc := saveProfileStore
	if app.saveProfileStoreHook != nil {
		saveFunc = app.saveProfileStoreHook
	}
	if err := saveFunc(store); err != nil {
		rollbackErr := app.deleteProfileSecretStrict(ctx, manager, string(backendName), account)
		if rollbackErr != nil {
			return "", sanitizeSecretError(
				fmt.Errorf("save profile %q: %w (and failed to roll back vault entry in %s: %v)", profileName, err, backendName, rollbackErr),
				secretValue,
			)
		}
		return "", sanitizeSecretError(fmt.Errorf("save profile %q: %w", profileName, err), secretValue)
	}

	app.clearCachedTokensForProfile(profileName)
	return backendName, nil
}

func checkCredentialPathNotGitTracked(absPath string) error {
	parentDir := filepath.Dir(absPath)
	baseName := filepath.Base(absPath)
	if _, err := os.Stat(parentDir); err != nil {
		return fmt.Errorf("refusing to write credential to %q because parent directory could not be inspected for git tracking: %w", absPath, err)
	}

	inRepo, err := pathWithinGitRepository(parentDir)
	if err != nil {
		return fmt.Errorf("refusing to write credential to %q because git repository status could not be verified: %w", absPath, err)
	}
	if !inRepo {
		return nil
	}

	var stderrBuf bytes.Buffer
	gitCommand := exec.Command("git", "-C", parentDir, "ls-files", "--error-unmatch", "--", baseName)
	gitCommand.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	gitCommand.Stderr = &stderrBuf
	err = gitCommand.Run()
	if err == nil {
		return fmt.Errorf("refusing to write credential to %q because it is tracked by git", absPath)
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && strings.Contains(stderrBuf.String(), "did not match any file") {
		return nil
	}

	detail := strings.TrimSpace(stderrBuf.String())
	if detail == "" {
		detail = err.Error()
	}
	return fmt.Errorf("refusing to write credential to %q inside git repository because git tracking status could not be verified: %s", absPath, detail)
}

func pathWithinGitRepository(parentDir string) (bool, error) {
	if strings.TrimSpace(os.Getenv("GIT_DIR")) != "" || strings.TrimSpace(os.Getenv("GIT_WORK_TREE")) != "" {
		return true, nil
	}
	current := filepath.Clean(parentDir)
	for {
		gitPath := filepath.Join(current, ".git")
		_, err := os.Lstat(gitPath)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return true, fmt.Errorf("inspect %q: %w", gitPath, err)
		}
		next := filepath.Dir(current)
		if next == current {
			return false, nil
		}
		current = next
	}
}

func generateCredentialTempName() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate temporary file suffix: %w", err)
	}
	return ".boveda-cred-" + hex.EncodeToString(raw[:]) + ".tmp", nil
}

func compensationContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(parent), compensationTimeout)
}

func isUncertainOutcomeError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= http.StatusInternalServerError || apiErr.StatusCode == http.StatusRequestTimeout
	}
	// Transport EOF, connection reset, or decode errors leave server-side mutation state unknown.
	return true
}

func formatIssuanceError(operation, identityID string, err error, secrets ...string) error {
	sanitized := sanitizeSecretError(err, secrets...)
	if !isUncertainOutcomeError(err) {
		return apiError(sanitized)
	}
	var guidance string
	switch operation {
	case "provision.create_identity":
		if identityID != "" {
			guidance = fmt.Sprintf(
				"reconcile before retrying: inspect `boveda identity get %s` and `boveda audit list`; delete any partial identity with `boveda identity delete %s`",
				identityID, identityID,
			)
		} else {
			guidance = "reconcile before retrying: inspect `boveda identity list` and `boveda audit list`; delete any partial identity before re-running"
		}
	case "identity.secret.create":
		guidance = fmt.Sprintf(
			"reconcile before retrying: inspect `boveda identity get %s` and `boveda audit list --action identity.secret.create`; revoke any unintended secret with `boveda identity secret revoke %s <secret-id>`",
			identityID, identityID,
		)
	case "auth.login":
		if identityID != "" {
			guidance = fmt.Sprintf(
				"reconcile before retrying: inspect `boveda audit list --actor %s`; if a session token may have been issued, run `boveda identity revoke-tokens %s`",
				identityID, identityID,
			)
		} else {
			guidance = "reconcile before retrying: inspect `boveda audit list`; if a session token may have been issued, run `boveda identity revoke-tokens <identity-id>`"
		}
	default:
		guidance = "reconcile server state via `boveda audit list` before retrying"
	}
	return runtimeError(fmt.Errorf("%v (outcome unknown; did not retry automatically; %s)", sanitized, guidance))
}

func compensateProvisionFailure(
	parentCtx context.Context,
	apiClient *client.Client,
	createdIdentity client.Identity,
	mintedSecret *client.CreateClientSecretResponse,
	causeErr error,
	secretsToRedact ...string,
) error {
	cleanCause := sanitizeSecretError(causeErr, secretsToRedact...)
	cleanupCtx, cancel := compensationContext(parentCtx)
	defer cancel()

	identityID := createdIdentity.ID
	if mintedSecret == nil {
		// Secret creation failed after identity creation. Because the server API does not support
		// an atomic unchanged-state precondition on DELETE, inspect and preserve the identity
		// rather than issuing an unconditional delete that could race with concurrent admin updates.
		current, getErr := apiClient.GetIdentity(cleanupCtx, identityID)
		if getErr != nil {
			if isUncertainOutcomeError(causeErr) {
				return runtimeError(fmt.Errorf(
					"mint client secret for newly created identity %q failed with unknown outcome: %v; cleanup check failed (%v); identity preserved; inspect `boveda identity get %s` and `boveda audit list`, revoke any unintended secret, or delete with `boveda identity delete %s`",
					identityID,
					cleanCause,
					sanitizeSecretError(getErr, secretsToRedact...),
					identityID,
					identityID,
				))
			}
			return runtimeError(fmt.Errorf(
				"mint client secret for newly created identity %q failed: %v; cleanup check failed (%v); identity preserved; inspect `boveda identity get %s` and delete if unused with `boveda identity delete %s`",
				identityID,
				cleanCause,
				sanitizeSecretError(getErr, secretsToRedact...),
				identityID,
				identityID,
			))
		}
		if !isProvisionedIdentityUnchanged(current, createdIdentity, "") {
			return runtimeError(fmt.Errorf(
				"mint client secret for newly created identity %q failed: %v; cleanup preserved identity %q because it is no longer unchanged (%d client secret(s) present); inspect `boveda identity get %s` and reconcile manually",
				identityID,
				cleanCause,
				identityID,
				len(current.ClientSecrets),
				identityID,
			))
		}
		if isUncertainOutcomeError(causeErr) {
			return runtimeError(fmt.Errorf(
				"mint client secret failed with unknown outcome: %v; newly created identity %q had no secrets at inspection and was preserved to avoid non-atomic deletion; reconcile `boveda audit list` and delete with `boveda identity delete %s` if unused",
				cleanCause,
				identityID,
				identityID,
			))
		}
		return apiError(fmt.Errorf(
			"%w (newly created identity %q had no secrets at inspection and was preserved to avoid non-atomic deletion; remove with `boveda identity delete %s` if unused)",
			cleanCause,
			identityID,
			identityID,
		))
	}

	// Delivery failed AFTER identity creation AND secret minting.
	secretID := mintedSecret.SecretID
	if revokeErr := apiClient.RevokeClientSecret(cleanupCtx, identityID, secretID); revokeErr != nil {
		return runtimeError(fmt.Errorf(
			"deliver provisioned credential failed: %v; cleanup failed to revoke newly minted client secret %q on identity %q (%v); identity preserved; reconcile with `boveda identity secret revoke %s %s` and inspect `boveda identity get %s`",
			cleanCause,
			secretID,
			identityID,
			sanitizeSecretError(revokeErr, secretsToRedact...),
			identityID,
			secretID,
			identityID,
		))
	}

	current, getErr := apiClient.GetIdentity(cleanupCtx, identityID)
	if getErr != nil {
		return runtimeError(fmt.Errorf(
			"deliver provisioned credential failed: %v; cleanup revoked client secret %q on identity %q and preserved identity %q (status check failed: %v); inspect `boveda identity get %s` before deleting with `boveda identity delete %s`",
			cleanCause,
			secretID,
			identityID,
			identityID,
			sanitizeSecretError(getErr, secretsToRedact...),
			identityID,
			identityID,
		))
	}
	if !isProvisionedIdentityUnchanged(current, createdIdentity, secretID) {
		return runtimeError(fmt.Errorf(
			"deliver provisioned credential failed: %v; cleanup revoked client secret %q and preserved identity %q because it was modified concurrently; inspect `boveda identity get %s`",
			cleanCause,
			secretID,
			identityID,
			identityID,
		))
	}
	return runtimeError(fmt.Errorf(
		"deliver provisioned credential failed: %v; cleanup revoked client secret %q and preserved newly created identity %q to avoid non-atomic deletion; verify with `boveda identity get %s` and remove with `boveda identity delete %s` if unused",
		cleanCause,
		secretID,
		identityID,
		identityID,
		identityID,
	))
}

func compensateClientSecretFailure(
	parentCtx context.Context,
	apiClient *client.Client,
	identityID string,
	minted client.CreateClientSecretResponse,
	causeErr error,
) error {
	cleanCause := sanitizeSecretError(causeErr, minted.ClientSecret)
	cleanupCtx, cancel := compensationContext(parentCtx)
	defer cancel()

	if revokeErr := apiClient.RevokeClientSecret(cleanupCtx, identityID, minted.SecretID); revokeErr != nil {
		return runtimeError(fmt.Errorf(
			"deliver client secret failed: %v; cleanup failed to revoke newly minted client secret %q on identity %q (%v); preexisting identity preserved; reconcile with `boveda identity secret revoke %s %s`",
			cleanCause,
			minted.SecretID,
			identityID,
			sanitizeSecretError(revokeErr, minted.ClientSecret),
			identityID,
			minted.SecretID,
		))
	}
	return runtimeError(fmt.Errorf(
		"deliver client secret failed: %v; cleanup revoked newly minted client secret %q on preexisting identity %q",
		cleanCause,
		minted.SecretID,
		identityID,
	))
}

func compensateLoginTokenFailure(
	parentCtx context.Context,
	baseURL string,
	httpClient *http.Client,
	tokenResponse client.TokenResponse,
	causeErr error,
) error {
	accessToken := strings.TrimSpace(tokenResponse.AccessToken)
	cleanCause := sanitizeSecretError(causeErr, accessToken)
	identityID := strings.TrimSpace(tokenResponse.IdentityID)

	cleanupCtx, cancel := compensationContext(parentCtx)
	defer cancel()

	var options []client.Option
	if httpClient != nil {
		options = append(options, client.WithHTTPClient(httpClient))
	}
	options = append(options, client.WithToken(accessToken))
	revokeClient, err := client.New(baseURL, options...)
	if err != nil {
		return runtimeError(fmt.Errorf(
			"deliver login token failed: %v; cleanup could not construct revocation client for identity %q (%v); reconcile with `boveda identity revoke-tokens %s`",
			cleanCause,
			identityID,
			sanitizeSecretError(err, accessToken),
			identityID,
		))
	}
	if revokeErr := revokeClient.RevokeToken(cleanupCtx); revokeErr != nil {
		return runtimeError(fmt.Errorf(
			"deliver login token failed: %v; cleanup failed to revoke newly issued session token for identity %q (%v); reconcile with `boveda identity revoke-tokens %s`",
			cleanCause,
			identityID,
			sanitizeSecretError(revokeErr, accessToken),
			identityID,
		))
	}
	return runtimeError(fmt.Errorf(
		"deliver login token failed: %v; cleanup revoked newly issued session token for identity %q",
		cleanCause,
		identityID,
	))
}

func isProvisionedIdentityUnchanged(current, created client.Identity, ownedSecretID string) bool {
	if current.ID != created.ID ||
		!current.CreatedAt.Equal(created.CreatedAt) ||
		current.Name != created.Name ||
		current.Description != created.Description ||
		current.AuthType != created.AuthType ||
		current.IsAdmin != created.IsAdmin ||
		current.Disabled != created.Disabled ||
		current.NetworkScope != created.NetworkScope ||
		current.TokenTTLSeconds != created.TokenTTLSeconds ||
		current.MaxTTLSeconds != created.MaxTTLSeconds ||
		!slices.Equal(current.AllowedCIDRs, created.AllowedCIDRs) ||
		!policyRulesEqual(current.Policies, created.Policies) ||
		!reflect.DeepEqual(current.OIDC, created.OIDC) ||
		!timePointersEqual(current.RevokedBefore, created.RevokedBefore) {
		return false
	}

	if ownedSecretID == "" {
		return len(current.ClientSecrets) == 0 && current.UpdatedAt.Equal(created.UpdatedAt)
	}
	if len(current.ClientSecrets) != 1 {
		return false
	}
	secret := current.ClientSecrets[0]
	if secret.ID != ownedSecretID || secret.RevokedAt == nil || secret.RevokedAt.IsZero() {
		return false
	}
	if current.UpdatedAt.After(secret.RevokedAt.UTC()) {
		return false
	}
	return true
}

func policyRulesEqual(left, right []client.PolicyRule) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index].Effect != right[index].Effect ||
			!slices.Equal(left[index].Projects, right[index].Projects) ||
			!slices.Equal(left[index].Environments, right[index].Environments) ||
			!slices.Equal(left[index].Paths, right[index].Paths) ||
			!slices.Equal(left[index].Actions, right[index].Actions) {
			return false
		}
	}
	return true
}

func timePointersEqual(left, right *time.Time) bool {
	if left == nil && right == nil {
		return true
	}
	if left == nil || right == nil {
		return false
	}
	return left.Equal(*right)
}

type sanitizedSecretError struct {
	message   string
	sentinels []error
}

func (e *sanitizedSecretError) Error() string {
	return e.message
}

func (e *sanitizedSecretError) Is(target error) bool {
	for _, sentinel := range e.sentinels {
		if errors.Is(sentinel, target) {
			return true
		}
	}
	return false
}

func sanitizeSecretError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	redacted := message
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		redacted = strings.ReplaceAll(redacted, secret, "[REDACTED]")
		if trimmed := strings.TrimSpace(secret); trimmed != "" && trimmed != secret {
			redacted = strings.ReplaceAll(redacted, trimmed, "[REDACTED]")
		}
	}
	if redacted == message {
		return err
	}
	var sentinels []error
	for _, candidate := range []error{
		os.ErrExist,
		os.ErrPermission,
		os.ErrNotExist,
		context.DeadlineExceeded,
		context.Canceled,
		credstore.ErrLocked,
		credstore.ErrUnavailable,
		credstore.ErrNotFound,
	} {
		if errors.Is(err, candidate) {
			sentinels = append(sentinels, candidate)
		}
	}
	return &sanitizedSecretError{
		message:   redacted,
		sentinels: sentinels,
	}
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/model"
)

const (
	agentSafePolicySchemaVersion = 1
	maxAgentSafePolicyBytes      = 1 << 20 // 1 MiB

	agentSafeOpIdentityProvision    = "identity.provision"
	agentSafeOpIdentitySecretCreate = "identity.secret.create"
	agentSafeOpAuthLogin            = "auth.login"
	agentSafeOpIdentityApply        = client.PlanOperationIdentityApply
	agentSafeOpSecretPut            = client.PlanOperationSecretPut
	agentSafeOpSecretRollback       = client.PlanOperationSecretRollback
	agentSafeOpRun                  = "run"
)

// knownShellWrappers lists executable basenames (lowercased, without Windows extensions)
// that must never be permitted as pinned `boveda run` consumers in agent-safe mode.
var knownShellWrappers = map[string]struct{}{
	"ash":        {},
	"bash":       {},
	"chroot":     {},
	"cmd":        {},
	"csh":        {},
	"dash":       {},
	"doas":       {},
	"env":        {},
	"eval":       {},
	"exec":       {},
	"fish":       {},
	"ionice":     {},
	"ksh":        {},
	"mksh":       {},
	"nice":       {},
	"nohup":      {},
	"powershell": {},
	"pwsh":       {},
	"script":     {},
	"sh":         {},
	"stdbuf":     {},
	"su":         {},
	"sudo":       {},
	"tcsh":       {},
	"timeout":    {},
	"xargs":      {},
	"zsh":        {},
}

type agentSafePolicy struct {
	SchemaVersion int                  `json:"schema_version"`
	Exceptions    []agentSafeException `json:"exceptions"`
}

type agentSafeException struct {
	ID          string                 `json:"id,omitempty"`
	Description string                 `json:"description,omitempty"`
	Server      string                 `json:"server"`
	Listener    string                 `json:"listener"`
	Identity    string                 `json:"identity"`
	Operation   string                 `json:"operation"`
	Target      string                 `json:"target"`
	ExpiresAt   *time.Time             `json:"expires_at"`
	Issuance    *agentSafeIssuanceRule `json:"issuance,omitempty"`
	Plan        *agentSafePlanRule     `json:"plan,omitempty"`
	Run         *agentSafeRunRule      `json:"run,omitempty"`
}

type agentSafeIssuanceRule struct {
	DestinationKind      string                     `json:"destination_kind"`
	SaveProfile          string                     `json:"save_profile,omitempty"`
	OutFile              string                     `json:"out_file,omitempty"`
	OutFileDir           string                     `json:"out_file_dir,omitempty"`
	Provision            *agentSafeProvisionRule    `json:"provision,omitempty"`
	IdentitySecretCreate *agentSafeSecretCreateRule `json:"identity_secret_create,omitempty"`
	AuthLogin            *agentSafeLoginRule        `json:"auth_login,omitempty"`
}

type agentSafeProvisionRule struct {
	Name              string   `json:"name"`
	ID                string   `json:"id,omitempty"`
	Description       string   `json:"description,omitempty"`
	SecretDescription string   `json:"secret_description,omitempty"`
	SecretTTL         string   `json:"secret_ttl,omitempty"`
	Admin             bool     `json:"admin,omitempty"`
	AgentAccess       string   `json:"agent_access,omitempty"`
	Network           string   `json:"network,omitempty"`
	CIDRs             []string `json:"cidrs,omitempty"`
	TokenTTLSeconds   int      `json:"token_ttl_seconds,omitempty"`
	MaxTTLSeconds     int      `json:"max_ttl_seconds,omitempty"`
	Allow             []string `json:"allow,omitempty"`
	Deny              []string `json:"deny,omitempty"`
	PublicURL         string   `json:"public_url,omitempty"`
}

type agentSafeSecretCreateRule struct {
	Description string `json:"description,omitempty"`
	ExpiresIn   string `json:"expires_in,omitempty"`
}

type agentSafeLoginRule struct {
	AuthMethod string `json:"auth_method"`
	ClientID   string `json:"client_id,omitempty"`
	IdentityID string `json:"identity_id,omitempty"`
	Audience   string `json:"audience,omitempty"`
}

type agentSafePlanRule struct {
	PlanID string `json:"plan_id"`
}

type agentSafeRunRule struct {
	Executable string   `json:"executable"`
	SHA256     string   `json:"sha256"`
	Args       []string `json:"args,omitempty"`
	WorkingDir string   `json:"working_dir"`
	Project    string   `json:"project"`
	Env        string   `json:"env"`
	Path       string   `json:"path"`
	Prefix     string   `json:"prefix,omitempty"`
}

func decodeAndValidateAgentSafePolicy(raw []byte) (agentSafePolicy, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	var parsed agentSafePolicy
	if err := decoder.Decode(&parsed); err != nil {
		return agentSafePolicy{}, newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator agent-safe policy could not be parsed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return agentSafePolicy{}, newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator agent-safe policy contains trailing data")
	}

	if err := validateAgentSafePolicy(&parsed); err != nil {
		return agentSafePolicy{}, err
	}
	return parsed, nil
}

func validateAgentSafePolicy(policyDoc *agentSafePolicy) error {
	if policyDoc.SchemaVersion != agentSafePolicySchemaVersion {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "unsupported operator agent-safe policy schema version")
	}

	for index := range policyDoc.Exceptions {
		exception := &policyDoc.Exceptions[index]
		if err := validateAgentSafeException(exception); err != nil {
			return err
		}
	}
	return nil
}

func validateAgentSafeException(exception *agentSafeException) error {
	normalizedServer, err := normalizeAgentSafeServerURL(exception.Server)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy exception has invalid server URL")
	}
	exception.Server = normalizedServer

	exception.Listener = strings.ToLower(strings.TrimSpace(exception.Listener))
	if exception.Listener != client.ListenerWorkload && exception.Listener != client.ListenerAdmin {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy exception has invalid listener")
	}

	exception.Identity = strings.TrimSpace(exception.Identity)
	if exception.Identity == "" {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy exception requires identity")
	}

	exception.Operation = strings.TrimSpace(exception.Operation)
	exception.Target = strings.TrimSpace(exception.Target)
	if exception.Target == "" {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy exception requires target")
	}

	if exception.ExpiresAt == nil || exception.ExpiresAt.IsZero() {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy exception requires expires_at")
	}
	utcExpiry := exception.ExpiresAt.UTC()
	exception.ExpiresAt = &utcExpiry

	switch exception.Operation {
	case agentSafeOpIdentityProvision, agentSafeOpIdentitySecretCreate, agentSafeOpAuthLogin:
		if exception.Issuance == nil || exception.Plan != nil || exception.Run != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy issuance exception is malformed")
		}
		return validateAgentSafeIssuanceException(exception)

	case agentSafeOpIdentityApply, agentSafeOpSecretPut, agentSafeOpSecretRollback:
		if exception.Plan == nil || exception.Issuance != nil || exception.Run != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy plan exception is malformed")
		}
		exception.Plan.PlanID = strings.TrimSpace(exception.Plan.PlanID)
		if exception.Plan.PlanID == "" {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy plan exception requires plan_id")
		}
		return nil

	case agentSafeOpRun:
		if exception.Run == nil || exception.Issuance != nil || exception.Plan != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy run exception is malformed")
		}
		return validateAgentSafeRunException(exception)

	default:
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy exception specifies unsupported operation")
	}
}

func validateAgentSafeIssuanceException(exception *agentSafeException) error {
	rule := exception.Issuance
	rule.DestinationKind = strings.ToLower(strings.TrimSpace(rule.DestinationKind))
	rule.SaveProfile = strings.TrimSpace(rule.SaveProfile)
	rule.OutFile = strings.TrimSpace(rule.OutFile)
	rule.OutFileDir = strings.TrimSpace(rule.OutFileDir)

	switch rule.DestinationKind {
	case string(credentialDestinationProfile):
		if rule.SaveProfile == "" || rule.OutFile != "" || rule.OutFileDir != "" {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy profile issuance destination is invalid")
		}
		if _, err := validateCredentialProfileName(rule.SaveProfile); err != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy save_profile name is invalid")
		}

	case string(credentialDestinationFile):
		if rule.SaveProfile != "" {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy file issuance destination cannot set save_profile")
		}
		hasOutFile := rule.OutFile != ""
		hasOutFileDir := rule.OutFileDir != ""
		if hasOutFile == hasOutFileDir {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy file issuance requires exactly one of out_file or out_file_dir")
		}
		if hasOutFile {
			cleaned, err := validateAbsoluteCleanPolicyPath(rule.OutFile)
			if err != nil {
				return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy out_file must be an absolute clean path")
			}
			rule.OutFile = cleaned
		}
		if hasOutFileDir {
			cleaned, err := validateAbsoluteCleanPolicyPath(rule.OutFileDir)
			if err != nil {
				return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy out_file_dir must be an absolute clean path")
			}
			rule.OutFileDir = cleaned
		}

	default:
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy issuance destination_kind must be file or profile")
	}

	switch exception.Operation {
	case agentSafeOpIdentityProvision:
		if rule.Provision == nil || rule.IdentitySecretCreate != nil || rule.AuthLogin != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.provision rule is malformed")
		}
		provision := rule.Provision
		provision.Name = strings.TrimSpace(provision.Name)
		provision.ID = strings.TrimSpace(provision.ID)
		provision.Description = strings.TrimSpace(provision.Description)
		provision.SecretDescription = strings.TrimSpace(provision.SecretDescription)
		provision.SecretTTL = strings.TrimSpace(provision.SecretTTL)
		provision.AgentAccess = strings.TrimSpace(provision.AgentAccess)
		provision.Network = strings.TrimSpace(provision.Network)
		provision.PublicURL = strings.TrimRight(strings.TrimSpace(provision.PublicURL), "/")
		if provision.Name == "" {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.provision requires name")
		}
		if provision.TokenTTLSeconds < 0 || provision.MaxTTLSeconds < 0 {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.provision TTLs must be non-negative")
		}
		if provision.SecretTTL != "" {
			duration, err := parseExtendedDuration(provision.SecretTTL)
			if err != nil || duration <= 0 {
				return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.provision has invalid secret_ttl")
			}
		}
		if provision.PublicURL != "" && !validEnrollmentURL(provision.PublicURL) {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.provision has invalid public_url")
		}
		if _, err := parsePolicyFlags(provision.Allow, provision.Deny); err != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.provision has invalid policy rules")
		}
		expectedTarget := canonicalIdentityTarget(provision.ID, provision.Name)
		if exception.Target != expectedTarget {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.provision target does not match provisioned identity")
		}
		return nil

	case agentSafeOpIdentitySecretCreate:
		if rule.IdentitySecretCreate == nil || rule.Provision != nil || rule.AuthLogin != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.secret.create rule is malformed")
		}
		createRule := rule.IdentitySecretCreate
		createRule.Description = strings.TrimSpace(createRule.Description)
		createRule.ExpiresIn = strings.TrimSpace(createRule.ExpiresIn)
		if createRule.ExpiresIn != "" {
			duration, err := parseExtendedDuration(createRule.ExpiresIn)
			if err != nil || duration <= 0 {
				return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.secret.create has invalid expires_in")
			}
		}
		if !strings.HasPrefix(exception.Target, "identity/") || strings.TrimPrefix(exception.Target, "identity/") == "" {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy identity.secret.create target must be identity/<id>")
		}
		return nil

	case agentSafeOpAuthLogin:
		if rule.AuthLogin == nil || rule.Provision != nil || rule.IdentitySecretCreate != nil {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy auth.login rule is malformed")
		}
		loginRule := rule.AuthLogin
		loginRule.AuthMethod = strings.ToLower(strings.TrimSpace(loginRule.AuthMethod))
		loginRule.ClientID = strings.TrimSpace(loginRule.ClientID)
		loginRule.IdentityID = strings.TrimSpace(loginRule.IdentityID)
		loginRule.Audience = strings.TrimSpace(loginRule.Audience)
		switch loginRule.AuthMethod {
		case "universal":
			if loginRule.ClientID == "" || loginRule.IdentityID != "" || loginRule.Audience != "" {
				return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy universal auth.login rule is invalid")
			}
			if loginRule.ClientID != exception.Identity || exception.Target != "identity/"+exception.Identity {
				return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy universal auth.login identity/target mismatch")
			}
		case "oidc":
			if loginRule.IdentityID == "" || loginRule.ClientID != "" {
				return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy oidc auth.login rule is invalid")
			}
			if loginRule.IdentityID != exception.Identity || exception.Target != "identity/"+exception.Identity {
				return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy oidc auth.login identity/target mismatch")
			}
		default:
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy auth.login auth_method must be universal or oidc")
		}
		return nil

	default:
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy issuance operation is unsupported")
	}
}

func validateAgentSafeRunException(exception *agentSafeException) error {
	runRule := exception.Run
	execPath, err := validateAbsoluteCleanPolicyPath(runRule.Executable)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy run executable must be an absolute clean path")
	}
	if isForbiddenShellWrapper(execPath) {
		return newAgentSafeError(exitCodeAuth, reasonShellWrapperDenied, "shell wrappers are forbidden in agent-safe run policy")
	}
	runRule.Executable = execPath

	sha := strings.ToLower(strings.TrimSpace(runRule.SHA256))
	if len(sha) != 64 {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy run sha256 must be 64 hex characters")
	}
	if _, err := hex.DecodeString(sha); err != nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy run sha256 must be valid hexadecimal")
	}
	runRule.SHA256 = sha

	workDir, err := validateAbsoluteCleanPolicyPath(runRule.WorkingDir)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy run working_dir must be an absolute clean path")
	}
	runRule.WorkingDir = workDir

	runRule.Project = strings.TrimSpace(runRule.Project)
	runRule.Env = strings.TrimSpace(runRule.Env)
	if runRule.Project == "" || runRule.Env == "" {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy run requires project and env")
	}
	normPath, err := model.NormalizeFolderPath(runRule.Path)
	if err != nil {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy run has invalid folder path")
	}
	runRule.Path = normPath

	expectedTarget := canonicalFolderTarget(runRule.Project, runRule.Env, normPath)
	if exception.Target != expectedTarget {
		return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy run target does not match project/env/path")
	}

	if runRule.Prefix != "" {
		if strings.ContainsAny(runRule.Prefix, "=\x00\r\n") {
			return newAgentSafeError(exitCodeAuth, reasonPolicyInvalid, "operator policy run prefix is invalid")
		}
	}
	return nil
}

func validateAbsoluteCleanPolicyPath(raw string) (string, error) {
	if strings.ContainsRune(raw, '\x00') {
		return "", errors.New("path contains NUL byte")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw {
		return "", errors.New("path is empty or padded")
	}
	if !filepath.IsAbs(trimmed) {
		return "", errors.New("path must be absolute")
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned != trimmed {
		return "", errors.New("path must be clean and canonical")
	}
	return cleaned, nil
}

func isForbiddenShellWrapper(execPath string) bool {
	base := strings.ToLower(filepath.Base(execPath))
	for _, ext := range []string{".exe", ".cmd", ".bat", ".com", ".ps1"} {
		base = strings.TrimSuffix(base, ext)
	}
	_, denied := knownShellWrappers[base]
	return denied
}

func normalizeAgentSafeServerURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed == nil {
		return "", errors.New("invalid server URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("server URL must use http or https")
	}
	if parsed.Host == "" {
		return "", errors.New("server URL missing host")
	}
	if parsed.User != nil {
		return "", errors.New("server URL must not contain userinfo credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("server URL must not contain query or fragment")
	}
	parsed.Scheme = scheme
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return parsed.String(), nil
}

func canonicalIdentityTarget(id, name string) string {
	trimmedID := strings.TrimSpace(id)
	if trimmedID != "" {
		return "identity/" + trimmedID
	}
	return "identity/" + strings.TrimSpace(name)
}

func canonicalSecretTarget(project, env, folderPath, secretName string) (string, error) {
	p := strings.TrimSpace(project)
	e := strings.TrimSpace(env)
	n := strings.TrimSpace(secretName)
	if p == "" || e == "" || n == "" {
		return "", errors.New("missing secret scope")
	}
	normPath, err := model.NormalizeFolderPath(folderPath)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s/%s%s", p, e, model.JoinSecretPath(normPath, n)), nil
}

func canonicalFolderTarget(project, env, normPath string) string {
	return fmt.Sprintf("%s/%s%s", strings.TrimSpace(project), strings.TrimSpace(env), normPath)
}

type agentSafeMatchRequest struct {
	Server          string
	Listener        string // optional for pre-auth candidate filtering; required when RequireListener is true
	Identity        string // optional for pre-auth candidate filtering; required when RequireIdentity is true
	RequireIdentity bool
	RequireListener bool
	Operation       string
	Target          string
	Now             time.Time

	PlanID string

	Destination     *credentialDestination
	ProvisionParams *agentSafeProvisionParams
	SecretCreate    *agentSafeSecretCreateParams
	LoginParams     *agentSafeLoginParams
	RunParams       *agentSafeRunParams
}

type agentSafeProvisionParams struct {
	Name              string
	ID                string
	Description       string
	SecretDescription string
	SecretTTL         time.Duration
	HasSecretTTL      bool
	Admin             bool
	AgentAccess       string
	Network           string
	CIDRs             []string
	TokenTTLSeconds   int
	MaxTTLSeconds     int
	Policies          []client.PolicyRule
	PublicURL         string
}

type agentSafeSecretCreateParams struct {
	Description  string
	ExpiresIn    time.Duration
	HasExpiresIn bool
}

type agentSafeLoginParams struct {
	AuthMethod string
	ClientID   string
	IdentityID string
	Audience   string
}

type agentSafeRunParams struct {
	Executable string
	Args       []string
	Project    string
	Env        string
	Path       string
	Prefix     string
}

// matchAgentSafePolicy evaluates all exceptions in policy against req using a single
// evaluator. When Listener and Identity are empty, it returns all matching non-expired
// candidate exceptions for pre-auth verification; when both are populated, it enforces
// exact server, listener, identity, operation, target, parameters, and expiry binding.
func matchAgentSafePolicy(policyDoc agentSafePolicy, req agentSafeMatchRequest) ([]agentSafeException, error) {
	if req.RequireIdentity && strings.TrimSpace(req.Identity) == "" {
		return nil, newAgentSafeError(exitCodeAuth, reasonActorMismatch, "verified caller identity is missing")
	}
	if req.RequireListener {
		normalizedListener := strings.ToLower(strings.TrimSpace(req.Listener))
		if normalizedListener != client.ListenerWorkload && normalizedListener != client.ListenerAdmin {
			return nil, newAgentSafeError(exitCodeAuth, reasonListenerMismatch, "verified server listener is missing or invalid")
		}
		req.Listener = normalizedListener
	}

	now := req.Now.UTC()
	var (
		matched          []agentSafeException
		sawOpMatch       bool
		sawServerMatch   bool
		sawTargetMatch   bool
		sawParamsMatch   bool
		sawActorMatch    bool
		sawListenerMatch bool
		sawExpired       bool
	)

	for _, exception := range policyDoc.Exceptions {
		if exception.Operation != req.Operation {
			continue
		}
		sawOpMatch = true

		if exception.Server != req.Server {
			continue
		}
		sawServerMatch = true

		if exception.Target != req.Target {
			continue
		}
		sawTargetMatch = true

		if !matchExceptionSpecifics(exception, req) {
			continue
		}
		sawParamsMatch = true

		if req.RequireIdentity || req.Identity != "" {
			if exception.Identity != req.Identity {
				continue
			}
			sawActorMatch = true
		}

		if req.RequireListener || req.Listener != "" {
			if exception.Listener != req.Listener {
				continue
			}
			sawListenerMatch = true
		}

		if exception.ExpiresAt == nil || !now.Before(exception.ExpiresAt.UTC()) {
			sawExpired = true
			continue
		}

		matched = append(matched, exception)
	}

	if len(matched) > 0 {
		return matched, nil
	}

	switch {
	case sawExpired:
		return nil, newAgentSafeError(exitCodeAuth, reasonPolicyExpired, "matching operator policy exception has expired")
	case (req.RequireListener || req.Listener != "") && sawActorMatch && !sawListenerMatch:
		return nil, newAgentSafeError(exitCodeAuth, reasonListenerMismatch, "active listener does not match operator policy")
	case (req.RequireIdentity || req.Identity != "") && sawParamsMatch && !sawActorMatch:
		return nil, newAgentSafeError(exitCodeAuth, reasonActorMismatch, "active identity does not match operator policy")
	case sawTargetMatch && !sawParamsMatch:
		return nil, newAgentSafeError(exitCodeAuth, reasonParamsMismatch, "command parameters do not match operator policy")
	case sawServerMatch && !sawTargetMatch:
		return nil, newAgentSafeError(exitCodeAuth, reasonTargetMismatch, "operation target does not match operator policy")
	case sawOpMatch && !sawServerMatch:
		return nil, newAgentSafeError(exitCodeAuth, reasonServerMismatch, "resolved server URL does not match operator policy")
	default:
		return nil, newAgentSafeError(exitCodeAuth, reasonPolicyNoMatch, "operation is not authorized by operator policy")
	}
}

func matchExceptionSpecifics(exception agentSafeException, req agentSafeMatchRequest) bool {
	switch exception.Operation {
	case agentSafeOpIdentityApply, agentSafeOpSecretPut, agentSafeOpSecretRollback:
		return exception.Plan != nil && req.PlanID != "" && exception.Plan.PlanID == req.PlanID

	case agentSafeOpIdentityProvision:
		if exception.Issuance == nil || exception.Issuance.Provision == nil || req.Destination == nil || req.ProvisionParams == nil {
			return false
		}
		if !matchIssuanceDestination(exception.Issuance, *req.Destination) {
			return false
		}
		return matchProvisionParams(*exception.Issuance.Provision, *req.ProvisionParams)

	case agentSafeOpIdentitySecretCreate:
		if exception.Issuance == nil || exception.Issuance.IdentitySecretCreate == nil || req.Destination == nil || req.SecretCreate == nil {
			return false
		}
		if !matchIssuanceDestination(exception.Issuance, *req.Destination) {
			return false
		}
		return matchSecretCreateParams(*exception.Issuance.IdentitySecretCreate, *req.SecretCreate)

	case agentSafeOpAuthLogin:
		if exception.Issuance == nil || exception.Issuance.AuthLogin == nil || req.Destination == nil || req.LoginParams == nil {
			return false
		}
		if !matchIssuanceDestination(exception.Issuance, *req.Destination) {
			return false
		}
		return matchLoginParams(*exception.Issuance.AuthLogin, *req.LoginParams)

	case agentSafeOpRun:
		if exception.Run == nil || req.RunParams == nil {
			return false
		}
		return matchRunParams(*exception.Run, *req.RunParams)

	default:
		return false
	}
}

func matchIssuanceDestination(rule *agentSafeIssuanceRule, dest credentialDestination) bool {
	if string(dest.kind) != rule.DestinationKind {
		return false
	}
	switch dest.kind {
	case credentialDestinationProfile:
		return dest.saveProfile == rule.SaveProfile
	case credentialDestinationFile:
		cleanDest := filepath.Clean(dest.outFile)
		if rule.OutFile != "" {
			return cleanDest == rule.OutFile
		}
		if rule.OutFileDir != "" {
			return filepath.Dir(cleanDest) == rule.OutFileDir
		}
		return false
	default:
		return false
	}
}

func matchProvisionParams(rule agentSafeProvisionRule, params agentSafeProvisionParams) bool {
	if rule.Name != params.Name ||
		rule.ID != params.ID ||
		rule.Description != params.Description ||
		rule.Admin != params.Admin ||
		rule.AgentAccess != params.AgentAccess ||
		rule.PublicURL != params.PublicURL {
		return false
	}

	expectedSecretDesc := rule.SecretDescription
	if expectedSecretDesc == "" {
		expectedSecretDesc = "device enrollment"
	}
	if expectedSecretDesc != params.SecretDescription {
		return false
	}

	expectedNetwork := rule.Network
	if expectedNetwork == "" {
		expectedNetwork = client.NetworkScopePrivateOnly
	}
	if expectedNetwork != params.Network {
		return false
	}

	expectedTokenTTL := rule.TokenTTLSeconds
	expectedMaxTTL := rule.MaxTTLSeconds
	if expectedTokenTTL == 0 {
		if rule.AgentAccess != "" {
			expectedTokenTTL = model.AgentMaxTokenTTLSeconds
		} else {
			expectedTokenTTL = int((15 * time.Minute).Seconds())
		}
	}
	if expectedMaxTTL == 0 {
		if rule.AgentAccess != "" {
			expectedMaxTTL = model.AgentMaxLifetimeSeconds
		} else {
			expectedMaxTTL = int((2 * time.Hour).Seconds())
		}
	}
	if expectedTokenTTL != params.TokenTTLSeconds || expectedMaxTTL != params.MaxTTLSeconds {
		return false
	}

	if rule.SecretTTL == "" {
		if params.HasSecretTTL {
			return false
		}
	} else {
		ruleDuration, err := parseExtendedDuration(rule.SecretTTL)
		if err != nil || !params.HasSecretTTL || ruleDuration != params.SecretTTL {
			return false
		}
	}

	ruleCIDRs := normalizeStringSlice(splitCommaList(rule.CIDRs))
	paramCIDRs := normalizeStringSlice(params.CIDRs)
	if !slices.Equal(ruleCIDRs, paramCIDRs) {
		return false
	}

	rulePolicies, err := parsePolicyFlags(rule.Allow, rule.Deny)
	if err != nil {
		return false
	}
	if !policyRuleSlicesEqual(rulePolicies, params.Policies) {
		return false
	}

	return true
}

func matchSecretCreateParams(rule agentSafeSecretCreateRule, params agentSafeSecretCreateParams) bool {
	if rule.Description != params.Description {
		return false
	}
	if rule.ExpiresIn == "" {
		return !params.HasExpiresIn
	}
	ruleDuration, err := parseExtendedDuration(rule.ExpiresIn)
	if err != nil || !params.HasExpiresIn || ruleDuration != params.ExpiresIn {
		return false
	}
	return true
}

func matchLoginParams(rule agentSafeLoginRule, params agentSafeLoginParams) bool {
	if rule.AuthMethod != params.AuthMethod {
		return false
	}
	switch rule.AuthMethod {
	case "universal":
		return rule.ClientID == params.ClientID
	case "oidc":
		if rule.IdentityID != params.IdentityID {
			return false
		}
		if rule.Audience != "" && rule.Audience != params.Audience {
			return false
		}
		if rule.Audience == "" && params.Audience != "" {
			return false
		}
		return true
	default:
		return false
	}
}

func matchRunParams(rule agentSafeRunRule, params agentSafeRunParams) bool {
	if rule.Executable != params.Executable {
		return false
	}
	if rule.Project != params.Project || rule.Env != params.Env || rule.Path != params.Path || rule.Prefix != params.Prefix {
		return false
	}
	if len(rule.Args) != len(params.Args) {
		return false
	}
	return slices.Equal(rule.Args, params.Args)
}

func normalizeStringSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	normalized := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			normalized = append(normalized, trimmed)
		}
	}
	slices.Sort(normalized)
	return normalized
}

func policyRuleSlicesEqual(left, right []client.PolicyRule) bool {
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

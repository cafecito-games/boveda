// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	observe "github.com/cafecito-games/observe/sdk/go"

	"github.com/cafecito-games/boveda/server/internal/auth"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/policy"
)

const (
	clientSecretRandomBytes = 32
	clientSecretPrefixLen   = 16
	generatedIDRandomBytes  = 8
)

// ListIdentities returns all sanitized identities sorted by ID (admin only).
func (v *Vault) ListIdentities(ctx context.Context, caller *Caller) ([]model.Identity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := v.authorizeAdmin(ctx, caller, "identity.list", "*", "*", "/"); err != nil {
		return nil, err
	}

	v.mu.RLock()
	identities := make([]model.Identity, 0, len(v.identities))
	for _, identity := range v.identities {
		identities = append(identities, identity.Sanitized())
	}
	v.mu.RUnlock()

	slices.SortFunc(identities, func(left, right model.Identity) int {
		return cmp.Compare(left.ID, right.ID)
	})
	return identities, nil
}

// GetIdentity returns a single sanitized identity by ID (admin only).
func (v *Vault) GetIdentity(ctx context.Context, caller *Caller, identityID string) (model.Identity, error) {
	if err := ctx.Err(); err != nil {
		return model.Identity{}, err
	}
	if err := model.ValidateSlug(identityID); err != nil {
		return model.Identity{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "identity.get", "*", "*", "/"); err != nil {
		return model.Identity{}, err
	}

	v.mu.RLock()
	identity, exists := v.identities[identityID]
	if !exists {
		v.mu.RUnlock()
		return model.Identity{}, fmt.Errorf("%w: identity %q", model.ErrNotFound, identityID)
	}
	sanitized := identity.Sanitized()
	v.mu.RUnlock()
	return sanitized, nil
}

// CreateIdentity creates and persists a new Universal Auth, OIDC, or Admin identity (admin only).
func (v *Vault) CreateIdentity(ctx context.Context, caller *Caller, request model.CreateIdentityRequest) (model.Identity, error) {
	if err := ctx.Err(); err != nil {
		return model.Identity{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "identity.create", "*", "*", "/"); err != nil {
		return model.Identity{}, err
	}

	name := strings.TrimSpace(request.Name)
	if name == "" {
		return model.Identity{}, fmt.Errorf("%w: identity name is required", model.ErrInvalidInput)
	}

	identityID := strings.TrimSpace(request.ID)
	if identityID == "" {
		if model.ValidateSlug(name) == nil {
			identityID = name
		} else {
			var err error
			identityID, err = generateHexID("id_", generatedIDRandomBytes)
			if err != nil {
				return model.Identity{}, err
			}
		}
	} else if err := model.ValidateSlug(identityID); err != nil {
		return model.Identity{}, err
	}

	authType := request.AuthType
	switch authType {
	case model.AuthTypeUniversal, model.AuthTypeOIDC, model.AuthTypeAdmin:
	default:
		return model.Identity{}, fmt.Errorf("%w: unsupported auth_type %q (supported: universal, oidc, admin)", model.ErrInvalidInput, authType)
	}

	networkScope := request.NetworkScope
	if networkScope == "" {
		if authType == model.AuthTypeOIDC {
			networkScope = model.NetworkScopeAny
		} else {
			networkScope = model.NetworkScopePrivateOnly
		}
	}
	if err := validateNetworkScope(networkScope); err != nil {
		return model.Identity{}, err
	}
	if err := validateAllowedCIDRs(request.AllowedCIDRs); err != nil {
		return model.Identity{}, err
	}
	if err := validateTTLBounds(request.TokenTTLSeconds, request.MaxTTLSeconds); err != nil {
		return model.Identity{}, err
	}
	if err := policy.ValidateRules(request.Policies); err != nil {
		return model.Identity{}, err
	}

	var oidcConfig *model.OIDCConfig
	if authType == model.AuthTypeOIDC {
		var err error
		oidcConfig, err = v.normalizeOIDCConfig(request.OIDC, v.config.Server.PublicURL)
		if err != nil {
			return model.Identity{}, err
		}
	}

	isAdmin := request.IsAdmin || authType == model.AuthTypeAdmin
	policies := make([]model.PolicyRule, len(request.Policies))
	for index, rule := range request.Policies {
		policies[index] = clonePolicyRule(rule)
	}

	now := v.currentTime().UTC()
	identity := &model.Identity{
		ID:              identityID,
		Name:            name,
		Description:     strings.TrimSpace(request.Description),
		AuthType:        authType,
		IsAdmin:         isAdmin,
		Disabled:        false,
		NetworkScope:    networkScope,
		AllowedCIDRs:    trimCIDRs(request.AllowedCIDRs),
		TokenTTLSeconds: request.TokenTTLSeconds,
		MaxTTLSeconds:   request.MaxTTLSeconds,
		Policies:        policies,
		OIDC:            oidcConfig,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if _, exists := v.identities[identityID]; exists {
		return model.Identity{}, fmt.Errorf("%w: identity %q", model.ErrAlreadyExists, identityID)
	}

	if err := v.persistIdentityLocked(ctx, identity); err != nil {
		return model.Identity{}, err
	}

	v.identities[identityID] = identity
	v.recordCallerAudit(ctx, caller, "identity.create", "", "", "/", "", "allowed", "", "identity_id="+identityID)
	return identity.Sanitized(), nil
}

// UpdateIdentity modifies mutable fields on an existing identity (admin only).
func (v *Vault) UpdateIdentity(ctx context.Context, caller *Caller, identityID string, request model.UpdateIdentityRequest) (model.Identity, error) {
	if err := ctx.Err(); err != nil {
		return model.Identity{}, err
	}
	if err := model.ValidateSlug(identityID); err != nil {
		return model.Identity{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "identity.update", "*", "*", "/"); err != nil {
		return model.Identity{}, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	existing, exists := v.identities[identityID]
	if !exists {
		return model.Identity{}, fmt.Errorf("%w: identity %q", model.ErrNotFound, identityID)
	}

	updated := cloneIdentity(existing)
	if request.Name != nil {
		trimmedName := strings.TrimSpace(*request.Name)
		if trimmedName == "" {
			return model.Identity{}, fmt.Errorf("%w: identity name cannot be empty", model.ErrInvalidInput)
		}
		updated.Name = trimmedName
	}
	if request.Description != nil {
		updated.Description = strings.TrimSpace(*request.Description)
	}
	if request.IsAdmin != nil {
		updated.IsAdmin = *request.IsAdmin
	}
	if request.Disabled != nil {
		updated.Disabled = *request.Disabled
	}
	if request.NetworkScope != nil {
		if err := validateNetworkScope(*request.NetworkScope); err != nil {
			return model.Identity{}, err
		}
		updated.NetworkScope = *request.NetworkScope
	}
	if request.AllowedCIDRs != nil {
		if err := validateAllowedCIDRs(*request.AllowedCIDRs); err != nil {
			return model.Identity{}, err
		}
		updated.AllowedCIDRs = trimCIDRs(*request.AllowedCIDRs)
	}
	if request.TokenTTLSeconds != nil {
		updated.TokenTTLSeconds = *request.TokenTTLSeconds
	}
	if request.MaxTTLSeconds != nil {
		updated.MaxTTLSeconds = *request.MaxTTLSeconds
	}
	if err := validateTTLBounds(updated.TokenTTLSeconds, updated.MaxTTLSeconds); err != nil {
		return model.Identity{}, err
	}
	if request.Policies != nil {
		if err := policy.ValidateRules(*request.Policies); err != nil {
			return model.Identity{}, err
		}
		clonedRules := make([]model.PolicyRule, len(*request.Policies))
		for index, rule := range *request.Policies {
			clonedRules[index] = clonePolicyRule(rule)
		}
		updated.Policies = clonedRules
	}
	if request.OIDC != nil {
		if updated.AuthType != model.AuthTypeOIDC {
			return model.Identity{}, fmt.Errorf("%w: cannot set oidc config on %s identity", model.ErrInvalidInput, updated.AuthType)
		}
		normalizedOIDC, err := v.normalizeOIDCConfig(request.OIDC, v.config.Server.PublicURL)
		if err != nil {
			return model.Identity{}, err
		}
		updated.OIDC = normalizedOIDC
	}

	updated.UpdatedAt = v.currentTime().UTC()
	if err := v.persistIdentityLocked(ctx, &updated); err != nil {
		return model.Identity{}, err
	}

	v.identities[identityID] = &updated
	v.recordCallerAudit(ctx, caller, "identity.update", "", "", "/", "", "allowed", "", "identity_id="+identityID)
	return updated.Sanitized(), nil
}

// DeleteIdentity removes an identity from storage and memory (admin only).
func (v *Vault) DeleteIdentity(ctx context.Context, caller *Caller, identityID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := model.ValidateSlug(identityID); err != nil {
		return err
	}
	if err := v.authorizeAdmin(ctx, caller, "identity.delete", "*", "*", "/"); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if _, exists := v.identities[identityID]; !exists {
		return fmt.Errorf("%w: identity %q", model.ErrNotFound, identityID)
	}

	if err := v.store.Delete(ctx, model.IdentityObjectKey(identityID)); err != nil {
		return fmt.Errorf("delete identity object %q: %w", identityID, err)
	}
	delete(v.identities, identityID)
	v.recordCallerAudit(ctx, caller, "identity.delete", "", "", "/", "", "allowed", "", "identity_id="+identityID)
	return nil
}

// CreateClientSecret mints a new Universal Auth client secret, stores its Argon2id hash, and returns the plaintext once (admin only).
func (v *Vault) CreateClientSecret(
	ctx context.Context,
	caller *Caller,
	identityID string,
	request model.CreateClientSecretRequest,
) (model.CreateClientSecretResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.CreateClientSecretResponse{}, err
	}
	if err := model.ValidateSlug(identityID); err != nil {
		return model.CreateClientSecretResponse{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "identity.secret.create", "*", "*", "/"); err != nil {
		return model.CreateClientSecretResponse{}, err
	}

	v.mu.RLock()
	existingCheck, exists := v.identities[identityID]
	var authType model.AuthType
	if exists {
		authType = existingCheck.AuthType
	}
	v.mu.RUnlock()

	if !exists {
		return model.CreateClientSecretResponse{}, fmt.Errorf("%w: identity %q", model.ErrNotFound, identityID)
	}
	if authType != model.AuthTypeUniversal && authType != model.AuthTypeAdmin {
		return model.CreateClientSecretResponse{}, fmt.Errorf("%w: client secrets are only supported for universal or admin identities", model.ErrInvalidInput)
	}

	plaintextSecret, err := crypto.GenerateRandomToken("bvd_sec_", clientSecretRandomBytes)
	if err != nil {
		return model.CreateClientSecretResponse{}, fmt.Errorf("generate client secret: %w", err)
	}
	secretID, err := generateHexID("csec_", generatedIDRandomBytes)
	if err != nil {
		return model.CreateClientSecretResponse{}, err
	}
	hash, err := crypto.HashSecretContext(ctx, plaintextSecret)
	if err != nil {
		return model.CreateClientSecretResponse{}, fmt.Errorf("hash client secret: %w", err)
	}

	prefix := plaintextSecret
	if len(prefix) > clientSecretPrefixLen {
		prefix = prefix[:clientSecretPrefixLen]
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	existing, stillExists := v.identities[identityID]
	if !stillExists {
		return model.CreateClientSecretResponse{}, fmt.Errorf("%w: identity %q", model.ErrNotFound, identityID)
	}

	now := v.currentTime().UTC()
	record := model.ClientSecretRecord{
		ID:          secretID,
		Prefix:      prefix,
		Description: strings.TrimSpace(request.Description),
		Hash:        hash,
		CreatedAt:   now,
	}
	if request.ExpiresAt != nil {
		utcExpiry := request.ExpiresAt.UTC()
		record.ExpiresAt = &utcExpiry
	}

	updated := cloneIdentity(existing)
	updated.ClientSecrets = append(updated.ClientSecrets, record)
	updated.UpdatedAt = now

	if err := v.persistIdentityLocked(ctx, &updated); err != nil {
		return model.CreateClientSecretResponse{}, err
	}
	v.identities[identityID] = &updated

	v.recordCallerAudit(ctx, caller, "identity.secret.create", "", "", "/", "", "allowed", "", fmt.Sprintf("identity_id=%s secret_id=%s", identityID, secretID))
	return model.CreateClientSecretResponse{
		SecretID:     secretID,
		ClientID:     identityID,
		ClientSecret: plaintextSecret,
		Prefix:       prefix,
		Description:  record.Description,
		CreatedAt:    now,
		ExpiresAt:    record.ExpiresAt,
	}, nil
}

// RevokeClientSecret marks a Universal Auth client secret as revoked (admin only).
func (v *Vault) RevokeClientSecret(ctx context.Context, caller *Caller, identityID, secretID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := model.ValidateSlug(identityID); err != nil {
		return err
	}
	if strings.TrimSpace(secretID) == "" {
		return fmt.Errorf("%w: secret_id is required", model.ErrInvalidInput)
	}
	if err := v.authorizeAdmin(ctx, caller, "identity.secret.revoke", "*", "*", "/"); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	existing, exists := v.identities[identityID]
	if !exists {
		return fmt.Errorf("%w: identity %q", model.ErrNotFound, identityID)
	}

	updated := cloneIdentity(existing)
	now := v.currentTime().UTC()
	found := false
	for index := range updated.ClientSecrets {
		if updated.ClientSecrets[index].ID == secretID {
			updated.ClientSecrets[index].RevokedAt = &now
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("%w: client secret %q on identity %q", model.ErrNotFound, secretID, identityID)
	}
	updated.UpdatedAt = now

	if err := v.persistIdentityLocked(ctx, &updated); err != nil {
		return err
	}
	v.identities[identityID] = &updated
	v.recordCallerAudit(ctx, caller, "identity.secret.revoke", "", "", "/", "", "allowed", "", fmt.Sprintf("identity_id=%s secret_id=%s", identityID, secretID))
	return nil
}

// RevokeIdentityTokens invalidates all tokens previously issued for identityID (admin only).
func (v *Vault) RevokeIdentityTokens(ctx context.Context, caller *Caller, identityID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := model.ValidateSlug(identityID); err != nil {
		return err
	}
	if err := v.authorizeAdmin(ctx, caller, "identity.tokens.revoke", "*", "*", "/"); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	existing, exists := v.identities[identityID]
	if !exists {
		return fmt.Errorf("%w: identity %q", model.ErrNotFound, identityID)
	}

	now := v.currentTime().UTC()
	updated := cloneIdentity(existing)
	updated.RevokedBefore = &now
	updated.UpdatedAt = now

	if err := v.persistIdentityLocked(ctx, &updated); err != nil {
		return err
	}
	v.identities[identityID] = &updated
	v.telemetry.RecordCounter(ctx, "boveda.auth.tokens.revoked", 1, observe.Attributes{
		"scope": "identity",
	})
	v.recordCallerAudit(ctx, caller, "identity.tokens.revoke", "", "", "/", "", "allowed", "", "identity_id="+identityID)
	return nil
}

// CheckPolicy evaluates whether an identity would be allowed to perform an action without mutating state (admin only).
func (v *Vault) CheckPolicy(ctx context.Context, caller *Caller, request model.PolicyCheckRequest) (model.PolicyCheckResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.PolicyCheckResponse{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "admin.policy.check", request.Project, request.Environment, request.Path); err != nil {
		return model.PolicyCheckResponse{}, err
	}

	identityID := strings.TrimSpace(request.IdentityID)
	if identityID == "" {
		return model.PolicyCheckResponse{}, fmt.Errorf("%w: identity_id is required", model.ErrInvalidInput)
	}

	v.mu.RLock()
	storedIdentity, exists := v.identities[identityID]
	var identityCopy *model.Identity
	if exists {
		cloned := cloneIdentity(storedIdentity)
		identityCopy = &cloned
	}
	v.mu.RUnlock()

	if !exists || identityCopy == nil {
		return model.PolicyCheckResponse{}, fmt.Errorf("%w: identity %q", model.ErrNotFound, identityID)
	}

	decision := policy.Evaluate(policy.Request{
		Identity:    identityCopy,
		Action:      request.Action,
		Project:     request.Project,
		Environment: request.Environment,
		Path:        request.Path,
		Listener:    request.Listener,
		SourceIP:    request.SourceIP,
	})

	return model.PolicyCheckResponse{
		Allowed:      decision.Allowed,
		Reason:       decision.Reason,
		MatchedRule:  decision.MatchedRule,
		DeniedByRule: decision.DeniedByRule,
	}, nil
}

// SimulateOIDC evaluates an OIDC identity's trust rules against synthetic claims or a live JWT (admin only).
func (v *Vault) SimulateOIDC(ctx context.Context, caller *Caller, request model.OIDCSimulateRequest) (model.OIDCSimulateResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.OIDCSimulateResponse{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "admin.oidc.simulate", "*", "*", "/"); err != nil {
		return model.OIDCSimulateResponse{}, err
	}

	identityID := strings.TrimSpace(request.IdentityID)
	if identityID == "" {
		return model.OIDCSimulateResponse{}, fmt.Errorf("%w: identity_id is required", model.ErrInvalidInput)
	}

	v.mu.RLock()
	storedIdentity, exists := v.identities[identityID]
	var identityCopy *model.Identity
	if exists {
		cloned := cloneIdentity(storedIdentity)
		identityCopy = &cloned
	}
	v.mu.RUnlock()

	if !exists || identityCopy == nil {
		return model.OIDCSimulateResponse{}, fmt.Errorf("%w: identity %q", model.ErrNotFound, identityID)
	}
	if identityCopy.AuthType != model.AuthTypeOIDC || identityCopy.OIDC == nil {
		return model.OIDCSimulateResponse{}, fmt.Errorf("%w: identity %q is not configured for oidc", model.ErrInvalidInput, identityID)
	}

	if trimmedJWT := strings.TrimSpace(request.JWT); trimmedJWT != "" {
		_, checks, _, err := v.oidcVerifier.VerifyJWT(ctx, *identityCopy.OIDC, trimmedJWT)
		return model.OIDCSimulateResponse{
			Allowed: err == nil,
			Checks:  checks,
		}, nil
	}

	if request.Claims != nil {
		allowed, checks := auth.SimulateClaims(*identityCopy.OIDC, request.Claims)
		return model.OIDCSimulateResponse{
			Allowed: allowed,
			Checks:  checks,
		}, nil
	}

	return model.OIDCSimulateResponse{}, fmt.Errorf("%w: either jwt or claims is required for oidc simulation", model.ErrInvalidInput)
}

func validateNetworkScope(scope model.NetworkScope) error {
	switch scope {
	case model.NetworkScopePrivateOnly, model.NetworkScopeAny:
		return nil
	default:
		return fmt.Errorf("%w: unsupported network_scope %q (supported: private_only, any)", model.ErrInvalidInput, scope)
	}
}

func validateAllowedCIDRs(cidrs []string) error {
	for _, entry := range cidrs {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			return fmt.Errorf("%w: allowed_cidrs contains an empty entry", model.ErrInvalidInput)
		}
		if _, err := netip.ParsePrefix(trimmed); err != nil {
			if _, addrErr := netip.ParseAddr(trimmed); addrErr != nil {
				return fmt.Errorf("%w: invalid CIDR or IP entry %q", model.ErrInvalidInput, entry)
			}
		}
	}
	return nil
}

func trimCIDRs(cidrs []string) []string {
	if len(cidrs) == 0 {
		return nil
	}
	trimmed := make([]string, 0, len(cidrs))
	for _, entry := range cidrs {
		cleaned := strings.TrimSpace(entry)
		if cleaned != "" {
			trimmed = append(trimmed, cleaned)
		}
	}
	return trimmed
}

func validateTTLBounds(tokenTTLSeconds, maxTTLSeconds int) error {
	if tokenTTLSeconds < 0 || maxTTLSeconds < 0 {
		return fmt.Errorf("%w: token TTL values cannot be negative", model.ErrInvalidInput)
	}
	if tokenTTLSeconds > 0 && maxTTLSeconds > 0 && tokenTTLSeconds > maxTTLSeconds {
		return fmt.Errorf("%w: token_ttl_seconds (%d) cannot exceed max_ttl_seconds (%d)", model.ErrInvalidInput, tokenTTLSeconds, maxTTLSeconds)
	}
	return nil
}

func (v *Vault) normalizeOIDCConfig(raw *model.OIDCConfig, defaultAudience string) (*model.OIDCConfig, error) {
	normalized, err := normalizeOIDCConfig(raw, defaultAudience)
	if err != nil {
		return nil, err
	}
	if v.oidcVerifier != nil {
		if err := v.oidcVerifier.ValidateEndpoints(normalized.Issuer, normalized.JWKSURL); err != nil {
			return nil, fmt.Errorf("%w: %v", model.ErrInvalidInput, err)
		}
	}
	return normalized, nil
}

func normalizeOIDCConfig(raw *model.OIDCConfig, defaultAudience string) (*model.OIDCConfig, error) {
	if raw == nil {
		return nil, fmt.Errorf("%w: oidc configuration is required for oidc identities", model.ErrInvalidInput)
	}
	normalized := &model.OIDCConfig{
		Provider: strings.TrimSpace(raw.Provider),
		Issuer:   strings.TrimSpace(raw.Issuer),
		JWKSURL:  strings.TrimSpace(raw.JWKSURL),
		Audience: strings.TrimSpace(raw.Audience),
		Subject:  strings.TrimSpace(raw.Subject),
	}
	if normalized.Issuer == "" && strings.EqualFold(normalized.Provider, "github") {
		normalized.Issuer = auth.GitHubOIDCIssuer
	}
	if normalized.Issuer == "" {
		return nil, fmt.Errorf("%w: oidc.issuer is required", model.ErrInvalidInput)
	}
	if normalized.Audience == "" {
		normalized.Audience = strings.TrimSpace(defaultAudience)
	}
	if len(raw.Claims) > 0 {
		normalized.Claims = make(map[string][]string, len(raw.Claims))
		for key, values := range raw.Claims {
			trimmedKey := strings.TrimSpace(key)
			if trimmedKey == "" {
				return nil, fmt.Errorf("%w: oidc.claims contains an empty claim key", model.ErrInvalidInput)
			}
			cleanedValues := make([]string, 0, len(values))
			for _, value := range values {
				trimmedValue := strings.TrimSpace(value)
				if trimmedValue != "" {
					cleanedValues = append(cleanedValues, trimmedValue)
				}
			}
			if len(cleanedValues) == 0 {
				return nil, fmt.Errorf("%w: oidc.claims[%q] must contain at least one pattern", model.ErrInvalidInput, trimmedKey)
			}
			normalized.Claims[trimmedKey] = cleanedValues
		}
	}
	return normalized, nil
}

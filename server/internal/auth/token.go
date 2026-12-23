// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cafecito-games/boveda/server/internal/model"
)

// TokenPrefix identifies signed Boveda bearer tokens.
const TokenPrefix = "bvd_tok_"

const (
	tokenClockSkewSeconds = 30
	fallbackTokenTTL      = 15 * time.Minute
	fallbackMaxTTL        = 2 * time.Hour
	tokenJTIByteLength    = 16
)

// TokenSigner signs and verifies short-lived Ed25519 Boveda bearer tokens.
type TokenSigner struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	now        func() time.Time
}

// NewTokenSigner constructs a TokenSigner from an Ed25519 keypair.
// If publicKey is empty and privateKey is valid, publicKey is derived from privateKey.
func NewTokenSigner(privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey) *TokenSigner {
	resolvedPublicKey := publicKey
	if len(resolvedPublicKey) == 0 && len(privateKey) == ed25519.PrivateKeySize {
		if derived, ok := privateKey.Public().(ed25519.PublicKey); ok {
			resolvedPublicKey = derived
		}
	}
	return &TokenSigner{
		privateKey: privateKey,
		publicKey:  resolvedPublicKey,
		now:        time.Now,
	}
}

// Sign encodes claims as raw-URL base64 JSON and signs it with Ed25519.
func (s *TokenSigner) Sign(claims model.TokenClaims) (string, error) {
	if len(s.privateKey) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("token signer has invalid Ed25519 private key length %d", len(s.privateKey))
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal token claims: %w", err)
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	signature := ed25519.Sign(s.privateKey, []byte(encodedPayload))
	encodedSignature := base64.RawURLEncoding.EncodeToString(signature)
	return TokenPrefix + encodedPayload + "." + encodedSignature, nil
}

// Verify validates token prefix, Ed25519 signature, required claims, and expiration (with 30s clock skew).
func (s *TokenSigner) Verify(token string) (model.TokenClaims, error) {
	if len(s.publicKey) != ed25519.PublicKeySize {
		return model.TokenClaims{}, fmt.Errorf("%w: token verifier has invalid public key", model.ErrUnauthorized)
	}
	if !strings.HasPrefix(token, TokenPrefix) {
		return model.TokenClaims{}, fmt.Errorf("%w: token missing %q prefix", model.ErrUnauthorized, TokenPrefix)
	}
	body := strings.TrimPrefix(token, TokenPrefix)
	encodedPayload, encodedSignature, found := strings.Cut(body, ".")
	if !found || encodedPayload == "" || encodedSignature == "" || strings.Contains(encodedSignature, ".") {
		return model.TokenClaims{}, fmt.Errorf("%w: malformed token structure", model.ErrUnauthorized)
	}

	signature, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return model.TokenClaims{}, fmt.Errorf("%w: invalid token signature encoding", model.ErrUnauthorized)
	}
	if !ed25519.Verify(s.publicKey, []byte(encodedPayload), signature) {
		return model.TokenClaims{}, fmt.Errorf("%w: invalid token signature", model.ErrUnauthorized)
	}

	payload, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		return model.TokenClaims{}, fmt.Errorf("%w: invalid token payload encoding", model.ErrUnauthorized)
	}

	var claims model.TokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return model.TokenClaims{}, fmt.Errorf("%w: invalid token claims payload", model.ErrUnauthorized)
	}
	if claims.JTI == "" || claims.Subject == "" || claims.ExpiresAt <= 0 {
		return model.TokenClaims{}, fmt.Errorf("%w: token missing required claims", model.ErrUnauthorized)
	}

	nowUnix := s.currentTime().Unix()
	if nowUnix > claims.ExpiresAt+tokenClockSkewSeconds {
		return model.TokenClaims{}, fmt.Errorf("%w: token expired", model.ErrUnauthorized)
	}
	if claims.MaxExpiresAt > 0 && nowUnix > claims.MaxExpiresAt+tokenClockSkewSeconds {
		return model.TokenClaims{}, fmt.Errorf("%w: token exceeded maximum lifetime", model.ErrUnauthorized)
	}
	if claims.IssuedAt > 0 && claims.IssuedAt > nowUnix+tokenClockSkewSeconds {
		return model.TokenClaims{}, fmt.Errorf("%w: token issued in the future", model.ErrUnauthorized)
	}

	return claims, nil
}

// IssueForIdentity mints a new signed short-lived session token for identity.
func (s *TokenSigner) IssueForIdentity(
	identity *model.Identity,
	authMethod string,
	listener model.ListenerKind,
	defaultTTL, defaultMaxTTL time.Duration,
) (string, model.TokenClaims, error) {
	if identity == nil {
		return "", model.TokenClaims{}, fmt.Errorf("%w: identity is required", model.ErrUnauthorized)
	}
	if identity.Disabled {
		return "", model.TokenClaims{}, fmt.Errorf("%w: identity is disabled", model.ErrUnauthorized)
	}

	ttl := resolveTTL(identity.TokenTTLSeconds, defaultTTL, fallbackTokenTTL)
	maxTTL := resolveTTL(identity.MaxTTLSeconds, defaultMaxTTL, fallbackMaxTTL)
	if identity.AgentAccess != "" {
		if !model.ValidAgentAccess(identity.AgentAccess) {
			return "", model.TokenClaims{}, fmt.Errorf("%w: identity has malformed agent_access", model.ErrUnauthorized)
		}
		if identity.IsAdmin || identity.AuthType == model.AuthTypeAdmin {
			return "", model.TokenClaims{}, fmt.Errorf("%w: restricted agent identity cannot hold admin privileges", model.ErrUnauthorized)
		}
		maxAgentTokenTTL := time.Duration(model.AgentMaxTokenTTLSeconds) * time.Second
		maxAgentLifetime := time.Duration(model.AgentMaxLifetimeSeconds) * time.Second
		if identity.TokenTTLSeconds > model.AgentMaxTokenTTLSeconds || identity.MaxTTLSeconds > model.AgentMaxLifetimeSeconds {
			return "", model.TokenClaims{}, fmt.Errorf("%w: restricted agent identity exceeds TTL ceilings", model.ErrUnauthorized)
		}
		if ttl > maxAgentTokenTTL {
			ttl = maxAgentTokenTTL
		}
		if maxTTL > maxAgentLifetime {
			maxTTL = maxAgentLifetime
		}
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}

	jti, err := generateTokenID()
	if err != nil {
		return "", model.TokenClaims{}, fmt.Errorf("generate token jti: %w", err)
	}

	now := s.currentTime().UTC()
	claims := model.TokenClaims{
		JTI:             jti,
		Subject:         identity.ID,
		IdentityName:    identity.Name,
		AuthMethod:      authMethod,
		IsAdmin:         identity.IsAdmin,
		AgentAccess:     identity.AgentAccess,
		TokenGeneration: identity.TokenGeneration,
		IssuedAt:        now.Unix(),
		ExpiresAt:       now.Add(ttl).Unix(),
		MaxExpiresAt:    now.Add(maxTTL).Unix(),
		Listener:        listener,
	}

	token, err := s.Sign(claims)
	if err != nil {
		return "", model.TokenClaims{}, err
	}
	return token, claims, nil
}

// Renew issues a refreshed token extending exp up to existing.MaxExpiresAt.
func (s *TokenSigner) Renew(existing model.TokenClaims, identity *model.Identity, defaultTTL time.Duration) (string, model.TokenClaims, error) {
	if identity == nil {
		return "", model.TokenClaims{}, fmt.Errorf("%w: identity is required", model.ErrUnauthorized)
	}
	if identity.Disabled {
		return "", model.TokenClaims{}, fmt.Errorf("%w: identity is disabled", model.ErrUnauthorized)
	}
	if existing.Subject != identity.ID {
		return "", model.TokenClaims{}, fmt.Errorf("%w: token subject does not match identity", model.ErrUnauthorized)
	}
	if existing.TokenGeneration != identity.TokenGeneration || existing.AgentAccess != identity.AgentAccess {
		return "", model.TokenClaims{}, fmt.Errorf("%w: token invalidated by identity restriction change", model.ErrUnauthorized)
	}

	now := s.currentTime().UTC()
	nowUnix := now.Unix()
	if existing.MaxExpiresAt <= nowUnix {
		return "", model.TokenClaims{}, fmt.Errorf("%w: token has reached maximum lifetime and cannot be renewed", model.ErrUnauthorized)
	}

	ttl := resolveTTL(identity.TokenTTLSeconds, defaultTTL, fallbackTokenTTL)
	if identity.AgentAccess != "" {
		if !model.ValidAgentAccess(identity.AgentAccess) {
			return "", model.TokenClaims{}, fmt.Errorf("%w: identity has malformed agent_access", model.ErrUnauthorized)
		}
		maxAgentTokenTTL := time.Duration(model.AgentMaxTokenTTLSeconds) * time.Second
		if identity.TokenTTLSeconds > model.AgentMaxTokenTTLSeconds || identity.MaxTTLSeconds > model.AgentMaxLifetimeSeconds {
			return "", model.TokenClaims{}, fmt.Errorf("%w: restricted agent identity exceeds TTL ceilings", model.ErrUnauthorized)
		}
		if ttl > maxAgentTokenTTL {
			ttl = maxAgentTokenTTL
		}
	}
	newExpiresAt := min(now.Add(ttl).Unix(), existing.MaxExpiresAt)

	jti, err := generateTokenID()
	if err != nil {
		return "", model.TokenClaims{}, fmt.Errorf("generate renewed token jti: %w", err)
	}

	renewed := model.TokenClaims{
		JTI:             jti,
		Subject:         identity.ID,
		IdentityName:    identity.Name,
		AuthMethod:      existing.AuthMethod,
		IsAdmin:         identity.IsAdmin,
		AgentAccess:     identity.AgentAccess,
		TokenGeneration: identity.TokenGeneration,
		IssuedAt:        nowUnix,
		ExpiresAt:       newExpiresAt,
		MaxExpiresAt:    existing.MaxExpiresAt,
		Listener:        existing.Listener,
	}

	token, err := s.Sign(renewed)
	if err != nil {
		return "", model.TokenClaims{}, err
	}
	return token, renewed, nil
}

func (s *TokenSigner) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func resolveTTL(identitySeconds int, defaultDuration, fallback time.Duration) time.Duration {
	if identitySeconds > 0 {
		return time.Duration(identitySeconds) * time.Second
	}
	if defaultDuration > 0 {
		return defaultDuration
	}
	return fallback
}

func generateTokenID() (string, error) {
	raw := make([]byte, tokenJTIByteLength)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "tok_" + hex.EncodeToString(raw), nil
}

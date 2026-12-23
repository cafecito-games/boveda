// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/policy"
)

// GitHubOIDCIssuer is the canonical OIDC issuer URL for GitHub Actions workflows.
const GitHubOIDCIssuer = "https://token.actions.githubusercontent.com"

const (
	jwksCacheTTL          = 15 * time.Minute
	jwksRefreshCooldown   = 30 * time.Second
	oidcClockSkewSeconds  = 60
	defaultOIDCHTTPClient = 10 * time.Second
	maxOIDCBodyBytes      = 1 << 20 // 1 MiB
	minRSAModulusBits     = 2048
)

// OIDCVerifier validates OIDC JWTs using cached JWKS discovered via OpenID Connect metadata.
type OIDCVerifier struct {
	httpClient *http.Client
	policy     OIDCEndpointPolicy
	mutex      sync.RWMutex
	cache      map[string]*jwksCacheEntry
	now        func() time.Time
}

type jwksCacheEntry struct {
	jwksURL            string
	keys               []parsedJWK
	fetchedAt          time.Time
	lastRefreshAttempt time.Time
}

type parsedJWK struct {
	kid       string
	kty       string
	alg       string
	publicKey crypto.PublicKey
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type openIDConfiguration struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

type jwksDocument struct {
	Keys []jwkRecord `json:"keys"`
}

type jwkRecord struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// GitHubOIDCOptions defines parameters for constructing a GitHub Actions OIDC configuration.
type GitHubOIDCOptions struct {
	Repo         string
	Refs         []string
	Environments []string
	Workflow     string
	Audience     string
	AllowBroad   bool
}

// NewOIDCVerifier constructs an OIDCVerifier that contacts discovery and JWKS endpoints
// under policy. When httpClient is nil a client is built that refuses blocked
// destinations at connect time and keeps redirects on their original origin.
func NewOIDCVerifier(httpClient *http.Client, policy OIDCEndpointPolicy) *OIDCVerifier {
	client := httpClient
	if client == nil {
		client = newOIDCHTTPClient(policy)
	}
	return &OIDCVerifier{
		httpClient: client,
		policy:     policy,
		cache:      make(map[string]*jwksCacheEntry),
		now:        time.Now,
	}
}

// VerifyJWT discovers JWKS (when needed), verifies the JWT signature and temporal bounds,
// and evaluates issuer, audience, subject, and custom claim rules.
func (v *OIDCVerifier) VerifyJWT(
	ctx context.Context,
	oidcConfig model.OIDCConfig,
	rawJWT string,
) (map[string]any, []model.OIDCCheckResult, string, error) {
	if strings.TrimSpace(oidcConfig.Issuer) == "" {
		detail := "oidc configuration is missing issuer"
		return nil, []model.OIDCCheckResult{{Name: "config", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrInvalidInput, detail)
	}

	parts := strings.Split(strings.TrimSpace(rawJWT), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		detail := "malformed JWT: expected 3 dot-separated segments"
		return nil, []model.OIDCCheckResult{{Name: "format", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}

	encodedHeader, encodedPayload, encodedSignature := parts[0], parts[1], parts[2]
	headerBytes, err := base64.RawURLEncoding.DecodeString(encodedHeader)
	if err != nil {
		detail := "invalid JWT header base64url encoding"
		return nil, []model.OIDCCheckResult{{Name: "header", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}

	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		detail := "invalid JWT header JSON"
		return nil, []model.OIDCCheckResult{{Name: "header", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}
	if !isSupportedJWTAlg(header.Alg) {
		detail := fmt.Sprintf("unsupported JWT signing algorithm %q", header.Alg)
		return nil, []model.OIDCCheckResult{{Name: "alg", Passed: false, Expected: "RS256|RS384|RS512|ES256|ES384|EdDSA", Actual: header.Alg, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}

	signatureBytes, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil {
		detail := "invalid JWT signature base64url encoding"
		return nil, []model.OIDCCheckResult{{Name: "signature", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}

	candidateKeys, err := v.resolveVerificationKeys(ctx, oidcConfig, header.Kid, header.Alg)
	if err != nil {
		detail := fmt.Sprintf("failed to resolve OIDC signing key: %v", err)
		return nil, []model.OIDCCheckResult{{Name: "jwks", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}
	if len(candidateKeys) == 0 {
		detail := fmt.Sprintf("no matching JWK found for kid %q and alg %q", header.Kid, header.Alg)
		return nil, []model.OIDCCheckResult{{Name: "signature", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}

	signingInput := []byte(encodedHeader + "." + encodedPayload)
	signatureValid := false
	for _, key := range candidateKeys {
		if verifyJWTSignature(header.Alg, key.publicKey, signingInput, signatureBytes) == nil {
			signatureValid = true
			break
		}
	}
	if !signatureValid {
		detail := fmt.Sprintf("JWT signature verification failed (alg=%s, kid=%s)", header.Alg, header.Kid)
		return nil, []model.OIDCCheckResult{{Name: "signature", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		detail := "invalid JWT payload base64url encoding"
		return nil, []model.OIDCCheckResult{{Name: "payload", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}

	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		detail := "invalid JWT payload JSON"
		return nil, []model.OIDCCheckResult{{Name: "payload", Passed: false, Detail: detail}}, detail, fmt.Errorf("%w: %s", model.ErrUnauthorized, detail)
	}

	checks := []model.OIDCCheckResult{
		{Name: "signature", Passed: true, Detail: fmt.Sprintf("verified %s signature", header.Alg)},
	}

	nowUnix := v.currentTime().UTC().Unix()
	temporalChecks := evaluateTemporalClaims(claims, nowUnix)
	checks = append(checks, temporalChecks...)

	_, policyChecks := SimulateClaims(oidcConfig, claims)
	checks = append(checks, policyChecks...)

	var failures []string
	for _, check := range checks {
		if !check.Passed {
			if check.Detail != "" {
				failures = append(failures, check.Detail)
			} else {
				failures = append(failures, fmt.Sprintf("check %q failed (expected %q, got %q)", check.Name, check.Expected, check.Actual))
			}
		}
	}

	if len(failures) > 0 {
		failureDetail := strings.Join(failures, "; ")
		return claims, checks, failureDetail, fmt.Errorf("%w: %s", model.ErrUnauthorized, failureDetail)
	}

	return claims, checks, "", nil
}

// SimulateClaims evaluates issuer, audience, subject, and custom claim rules offline without network calls.
func SimulateClaims(oidcConfig model.OIDCConfig, claims map[string]any) (bool, []model.OIDCCheckResult) {
	checks := make([]model.OIDCCheckResult, 0, 3+len(oidcConfig.Claims))
	allPassed := true

	expectedIssuer := strings.TrimSpace(oidcConfig.Issuer)
	actualIssuer, hasIssuer := stringClaim(claims, "iss")
	issuerPassed := expectedIssuer != "" && hasIssuer && actualIssuer == expectedIssuer
	issuerCheck := model.OIDCCheckResult{
		Name:     "iss",
		Passed:   issuerPassed,
		Expected: expectedIssuer,
		Actual:   actualIssuer,
	}
	if !issuerPassed {
		allPassed = false
		issuerCheck.Detail = fmt.Sprintf("issuer mismatch: got %q, expected %q", actualIssuer, expectedIssuer)
	}
	checks = append(checks, issuerCheck)

	expectedAudience := strings.TrimSpace(oidcConfig.Audience)
	actualAudiences := audienceClaim(claims)
	audiencePassed := expectedAudience != "" && slices.Contains(actualAudiences, expectedAudience)
	audienceCheck := model.OIDCCheckResult{
		Name:     "aud",
		Passed:   audiencePassed,
		Expected: expectedAudience,
		Actual:   strings.Join(actualAudiences, ", "),
	}
	if !audiencePassed {
		allPassed = false
		if expectedAudience == "" {
			audienceCheck.Detail = "configured audience is empty"
		} else {
			audienceCheck.Detail = fmt.Sprintf("audience mismatch: got [%s], expected %q", strings.Join(actualAudiences, ", "), expectedAudience)
		}
	}
	checks = append(checks, audienceCheck)

	if expectedSubject := strings.TrimSpace(oidcConfig.Subject); expectedSubject != "" {
		actualSubject, hasSubject := stringClaim(claims, "sub")
		subjectPassed := hasSubject && policy.MatchGlob(expectedSubject, actualSubject)
		subjectCheck := model.OIDCCheckResult{
			Name:     "sub",
			Passed:   subjectPassed,
			Expected: expectedSubject,
			Actual:   actualSubject,
		}
		if !subjectPassed {
			allPassed = false
			subjectCheck.Detail = fmt.Sprintf("subject mismatch: got %q, expected %q", actualSubject, expectedSubject)
		}
		checks = append(checks, subjectCheck)
	}

	for _, claimKey := range slices.Sorted(maps.Keys(oidcConfig.Claims)) {
		allowedPatterns := oidcConfig.Claims[claimKey]
		actualValues, exists := claimAsStrings(claims, claimKey)
		actualDisplay := strings.Join(actualValues, ", ")
		expectedDisplay := strings.Join(allowedPatterns, " | ")

		matched := false
		if exists && len(allowedPatterns) > 0 {
			for _, actualValue := range actualValues {
				for _, pattern := range allowedPatterns {
					if policy.MatchGlob(strings.TrimSpace(pattern), actualValue) {
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
		}

		claimCheck := model.OIDCCheckResult{
			Name:     "claim:" + claimKey,
			Passed:   matched,
			Expected: expectedDisplay,
			Actual:   actualDisplay,
		}
		if !matched {
			allPassed = false
			if !exists {
				claimCheck.Detail = fmt.Sprintf("claim %q is missing (expected %s)", claimKey, expectedDisplay)
			} else {
				claimCheck.Detail = fmt.Sprintf("claim %q mismatch: got %q, expected %s", claimKey, actualDisplay, expectedDisplay)
			}
		}
		checks = append(checks, claimCheck)
	}

	return allPassed, checks
}

// BuildGitHubOIDCConfig constructs a GitHub Actions OIDCConfig from high-level repository, ref, environment, and workflow options.
func BuildGitHubOIDCConfig(options GitHubOIDCOptions) (*model.OIDCConfig, error) {
	repository := strings.TrimSpace(options.Repo)
	workflow := strings.TrimSpace(options.Workflow)
	audience := strings.TrimSpace(options.Audience)

	if repository == "" && !options.AllowBroad {
		return nil, fmt.Errorf("%w: github oidc requires a repository (owner/name) unless allow_broad is true", model.ErrInvalidInput)
	}
	if repository != "" {
		owner, repoName, hasSlash := strings.Cut(repository, "/")
		if !hasSlash || strings.TrimSpace(owner) == "" || strings.TrimSpace(repoName) == "" || strings.Contains(repoName, "/") {
			return nil, fmt.Errorf("%w: github oidc repository %q must be in owner/name format", model.ErrInvalidInput, repository)
		}
	}

	claims := make(map[string][]string)
	if repository != "" {
		claims["repository"] = []string{repository}
	}

	if cleanedRefs := normalizeGitHubRefs(options.Refs); len(cleanedRefs) > 0 {
		claims["ref"] = cleanedRefs
	}
	if cleanedEnvironments := trimNonEmpty(options.Environments); len(cleanedEnvironments) > 0 {
		claims["environment"] = cleanedEnvironments
	}
	if workflow != "" {
		claims["job_workflow_ref"] = []string{normalizeGitHubWorkflowRef(repository, workflow)}
	}

	return &model.OIDCConfig{
		Provider: "github",
		Issuer:   GitHubOIDCIssuer,
		Audience: audience,
		Claims:   claims,
	}, nil
}

// GenerateSnippet produces copy-ready authentication snippets for "github-actions", "github-actions-cli", "github-actions-curl", or "universal-cli".
func GenerateSnippet(identity model.Identity, publicURL string, format string) (string, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(publicURL), "/")
	if baseURL == "" {
		baseURL = "https://boveda.example.com"
	}

	identityID := identity.ID
	if identityID == "" {
		identityID = "<identity-id>"
	}
	audience := baseURL
	if identity.OIDC != nil && strings.TrimSpace(identity.OIDC.Audience) != "" {
		audience = strings.TrimSpace(identity.OIDC.Audience)
	}

	switch strings.TrimSpace(format) {
	case "github-actions":
		audienceLine := ""
		if audience != baseURL {
			audienceLine = fmt.Sprintf("      audience: %q\n", audience)
		}
		return fmt.Sprintf(`# Boveda GitHub Actions OIDC snippet for identity %q (%s)
permissions:
  id-token: write
  contents: read

steps:
  - name: Fetch secrets from Boveda
    uses: cafecito-games/boveda/action@action/v1
    with:
      url: %q
      identity-id: %q
%s      project: <project>
      environment: <env>
      path: /
`, identity.Name, identityID, baseURL, identityID, audienceLine), nil

	case "github-actions-cli":
		return fmt.Sprintf(`# Boveda GitHub Actions OIDC CLI snippet for identity %q (%s)
permissions:
  id-token: write
  contents: read

steps:
  - name: Fetch secrets via Boveda OIDC
    env:
      BOVEDA_URL: %q
      BOVEDA_OIDC_IDENTITY_ID: %q
      BOVEDA_OIDC_AUDIENCE: %q
    run: |
      TMP_TOKEN_DIR="$(mktemp -d)"
      chmod 0700 "${TMP_TOKEN_DIR}"
      boveda auth login --oidc --out-file "${TMP_TOKEN_DIR}/token" --json
      BOVEDA_TOKEN_FILE="${TMP_TOKEN_DIR}/token" boveda secret list --project <project> --env <env> --path / --json
      rm -rf "${TMP_TOKEN_DIR}"
`, identity.Name, identityID, baseURL, identityID, audience), nil

	case "github-actions-curl":
		return fmt.Sprintf(`# Zero-action curl snippet for Boveda OIDC identity %q (%s)
# Requires workflow permissions: id-token: write
OIDC_JWT="$(curl -fsSL \
  -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=%s" | jq -r '.value')"

BOVEDA_TOKEN="$(curl -fsSL -X POST \
  -H "Content-Type: application/json" \
  -d "$(jq -nc --arg id %q --arg jwt "${OIDC_JWT}" '{identity_id: $id, jwt: $jwt}')" \
  "%s/v1/auth/oidc/login" | jq -r '.access_token')"

echo "::add-mask::${BOVEDA_TOKEN}"
echo "BOVEDA_TOKEN=${BOVEDA_TOKEN}" >> "${GITHUB_ENV}"
`, identity.Name, identityID, url.QueryEscape(audience), identityID, baseURL), nil

	case "universal-cli":
		return fmt.Sprintf(`# Boveda Universal Auth CLI snippet for identity %q (%s)
export BOVEDA_URL=%q
export BOVEDA_CLIENT_ID=%q
# Set BOVEDA_CLIENT_SECRET from your secret store or agent config (never commit it):
boveda auth login --client-id "${BOVEDA_CLIENT_ID}" --client-secret "${BOVEDA_CLIENT_SECRET}" --save-profile workstation --json
boveda --profile workstation whoami --json
`, identity.Name, identityID, baseURL, identityID), nil

	default:
		return "", fmt.Errorf("%w: unsupported snippet format %q (supported: github-actions, github-actions-cli, github-actions-curl, universal-cli)", model.ErrInvalidInput, format)
	}
}

func (v *OIDCVerifier) resolveVerificationKeys(
	ctx context.Context,
	oidcConfig model.OIDCConfig,
	kid string,
	alg string,
) ([]parsedJWK, error) {
	cacheKey := jwksCacheKey(oidcConfig)
	now := v.currentTime()

	v.mutex.RLock()
	entry, found := v.cache[cacheKey]
	var cachedKeys []parsedJWK
	var cacheFresh bool
	var refreshAllowed bool
	if found {
		cachedKeys = entry.keys
		cacheFresh = now.Sub(entry.fetchedAt) < jwksCacheTTL
		refreshAllowed = now.Sub(entry.lastRefreshAttempt) >= jwksRefreshCooldown
	}
	v.mutex.RUnlock()

	if found && cacheFresh {
		if matched := matchKeys(cachedKeys, kid, alg); len(matched) > 0 {
			return matched, nil
		}
		// Unknown kid while cache is still fresh: allow at most one refresh per cooldown window.
		if !refreshAllowed {
			return nil, nil
		}
	}

	refreshedEntry, err := v.fetchAndCacheJWKS(ctx, cacheKey, oidcConfig)
	if err != nil {
		return nil, err
	}
	return matchKeys(refreshedEntry.keys, kid, alg), nil
}

func (v *OIDCVerifier) fetchAndCacheJWKS(
	ctx context.Context,
	cacheKey string,
	oidcConfig model.OIDCConfig,
) (*jwksCacheEntry, error) {
	now := v.currentTime()

	jwksURL := strings.TrimSpace(oidcConfig.JWKSURL)
	if jwksURL == "" {
		discoveredURL, err := v.discoverJWKSURL(ctx, oidcConfig.Issuer)
		if err != nil {
			v.recordRefreshAttempt(cacheKey, now)
			return nil, err
		}
		jwksURL = discoveredURL
	} else if _, err := v.policy.ValidateEndpointURL("oidc.jwks_url", jwksURL); err != nil {
		v.recordRefreshAttempt(cacheKey, now)
		return nil, err
	}

	keys, err := v.fetchJWKS(ctx, jwksURL)
	if err != nil {
		v.recordRefreshAttempt(cacheKey, now)
		return nil, err
	}

	entry := &jwksCacheEntry{
		jwksURL:            jwksURL,
		keys:               keys,
		fetchedAt:          now,
		lastRefreshAttempt: now,
	}

	v.mutex.Lock()
	v.cache[cacheKey] = entry
	v.mutex.Unlock()

	return entry, nil
}

func (v *OIDCVerifier) recordRefreshAttempt(cacheKey string, attemptTime time.Time) {
	v.mutex.Lock()
	defer v.mutex.Unlock()
	if existing, ok := v.cache[cacheKey]; ok {
		existing.lastRefreshAttempt = attemptTime
	}
}

func (v *OIDCVerifier) discoverJWKSURL(ctx context.Context, issuer string) (string, error) {
	trimmedIssuer := strings.TrimSpace(issuer)
	if _, err := v.policy.ValidateEndpointURL("oidc.issuer", trimmedIssuer); err != nil {
		return "", err
	}

	discoveryURL := strings.TrimRight(trimmedIssuer, "/") + "/.well-known/openid-configuration"
	body, err := v.httpGetJSON(ctx, discoveryURL)
	if err != nil {
		return "", fmt.Errorf("fetch openid-configuration: %w", err)
	}
	var metadata openIDConfiguration
	if err := json.Unmarshal(body, &metadata); err != nil {
		return "", fmt.Errorf("decode openid-configuration: %w", err)
	}

	// Bind the document to the issuer it claims to describe. Without this, metadata
	// served from the configured URL could hand out signing keys for a different issuer.
	if strings.TrimSpace(metadata.Issuer) != trimmedIssuer {
		return "", fmt.Errorf(
			"openid-configuration issuer mismatch: document declares %q, configured issuer is %q",
			strings.TrimSpace(metadata.Issuer),
			trimmedIssuer,
		)
	}

	if _, err := v.policy.ValidateEndpointURL("jwks_uri", metadata.JWKSURI); err != nil {
		return "", fmt.Errorf("invalid jwks_uri in openid-configuration: %w", err)
	}
	return strings.TrimSpace(metadata.JWKSURI), nil
}

func (v *OIDCVerifier) fetchJWKS(ctx context.Context, jwksURL string) ([]parsedJWK, error) {
	body, err := v.httpGetJSON(ctx, jwksURL)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	var document jwksDocument
	if err := json.Unmarshal(body, &document); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}

	parsedKeys := make([]parsedJWK, 0, len(document.Keys))
	for _, record := range document.Keys {
		if record.Use != "" && record.Use != "sig" {
			continue
		}
		publicKey, parseErr := parseJWKPublicKey(record)
		if parseErr != nil {
			continue
		}
		parsedKeys = append(parsedKeys, parsedJWK{
			kid:       record.Kid,
			kty:       record.Kty,
			alg:       record.Alg,
			publicKey: publicKey,
		})
	}
	if len(parsedKeys) == 0 {
		return nil, errors.New("jwks document contained no usable signing keys")
	}
	return parsedKeys, nil
}

func (v *OIDCVerifier) httpGetJSON(ctx context.Context, targetURL string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")

	response, err := v.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = response.Body.Close()
	}()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d from %s", response.StatusCode, targetURL)
	}
	limited := io.LimitReader(response.Body, maxOIDCBodyBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(data) > maxOIDCBodyBytes {
		return nil, fmt.Errorf("response from %s exceeded %d bytes", targetURL, maxOIDCBodyBytes)
	}
	return data, nil
}

func (v *OIDCVerifier) currentTime() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now()
}

func jwksCacheKey(oidcConfig model.OIDCConfig) string {
	if trimmed := strings.TrimSpace(oidcConfig.JWKSURL); trimmed != "" {
		return "jwks:" + trimmed
	}
	return "issuer:" + strings.TrimRight(strings.TrimSpace(oidcConfig.Issuer), "/")
}

func matchKeys(keys []parsedJWK, kid, alg string) []parsedJWK {
	matched := make([]parsedJWK, 0, len(keys))
	for _, key := range keys {
		if kid != "" && key.kid != kid {
			continue
		}
		if key.alg != "" && key.alg != alg {
			continue
		}
		if !keyCompatibleWithAlg(key.publicKey, alg) {
			continue
		}
		matched = append(matched, key)
	}
	return matched
}

func parseJWKPublicKey(record jwkRecord) (crypto.PublicKey, error) {
	switch record.Kty {
	case "RSA":
		modulusBytes, err := base64.RawURLEncoding.DecodeString(record.N)
		if err != nil || len(modulusBytes) == 0 {
			return nil, errors.New("invalid RSA modulus")
		}
		exponentBytes, err := base64.RawURLEncoding.DecodeString(record.E)
		if err != nil || len(exponentBytes) == 0 {
			return nil, errors.New("invalid RSA exponent")
		}
		modulus := new(big.Int).SetBytes(modulusBytes)
		exponent := new(big.Int).SetBytes(exponentBytes)
		if modulus.BitLen() < minRSAModulusBits || !exponent.IsInt64() || exponent.Int64() < 3 {
			return nil, errors.New("invalid RSA key parameters")
		}
		return &rsa.PublicKey{
			N: modulus,
			E: int(exponent.Int64()),
		}, nil

	case "EC":
		var curve elliptic.Curve
		var coordSize int
		switch record.Crv {
		case "P-256":
			curve = elliptic.P256()
			coordSize = 32
		case "P-384":
			curve = elliptic.P384()
			coordSize = 48
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", record.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(record.X)
		if err != nil || len(xBytes) == 0 || len(xBytes) > coordSize {
			return nil, errors.New("invalid EC x coordinate")
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(record.Y)
		if err != nil || len(yBytes) == 0 || len(yBytes) > coordSize {
			return nil, errors.New("invalid EC y coordinate")
		}
		uncompressed := make([]byte, 1+coordSize*2)
		uncompressed[0] = 0x04
		copy(uncompressed[1+coordSize-len(xBytes):1+coordSize], xBytes)
		copy(uncompressed[1+coordSize*2-len(yBytes):], yBytes)
		publicKey, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, fmt.Errorf("invalid EC public key point: %w", err)
		}
		return publicKey, nil

	case "OKP":
		if record.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", record.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(record.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key")
		}
		return ed25519.PublicKey(xBytes), nil

	default:
		return nil, fmt.Errorf("unsupported JWK key type %q", record.Kty)
	}
}

func isSupportedJWTAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA":
		return true
	default:
		return false
	}
}

func keyCompatibleWithAlg(publicKey crypto.PublicKey, alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512":
		_, ok := publicKey.(*rsa.PublicKey)
		return ok
	case "ES256":
		ecKey, ok := publicKey.(*ecdsa.PublicKey)
		return ok && ecKey.Curve == elliptic.P256()
	case "ES384":
		ecKey, ok := publicKey.(*ecdsa.PublicKey)
		return ok && ecKey.Curve == elliptic.P384()
	case "EdDSA":
		_, ok := publicKey.(ed25519.PublicKey)
		return ok
	default:
		return false
	}
}

func verifyJWTSignature(alg string, publicKey crypto.PublicKey, signingInput, signature []byte) error {
	switch alg {
	case "RS256":
		rsaKey, ok := publicKey.(*rsa.PublicKey)
		if !ok {
			return errors.New("key is not RSA")
		}
		digest := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rsaKey, crypto.SHA256, digest[:], signature)

	case "RS384":
		rsaKey, ok := publicKey.(*rsa.PublicKey)
		if !ok {
			return errors.New("key is not RSA")
		}
		digest := sha512.Sum384(signingInput)
		return rsa.VerifyPKCS1v15(rsaKey, crypto.SHA384, digest[:], signature)

	case "RS512":
		rsaKey, ok := publicKey.(*rsa.PublicKey)
		if !ok {
			return errors.New("key is not RSA")
		}
		digest := sha512.Sum512(signingInput)
		return rsa.VerifyPKCS1v15(rsaKey, crypto.SHA512, digest[:], signature)

	case "ES256":
		ecKey, ok := publicKey.(*ecdsa.PublicKey)
		if !ok || ecKey.Curve != elliptic.P256() {
			return errors.New("key is not P-256 ECDSA")
		}
		if len(signature) != 64 {
			return errors.New("invalid ES256 signature length")
		}
		digest := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		if !ecdsa.Verify(ecKey, digest[:], r, s) {
			return errors.New("ES256 signature mismatch")
		}
		return nil

	case "ES384":
		ecKey, ok := publicKey.(*ecdsa.PublicKey)
		if !ok || ecKey.Curve != elliptic.P384() {
			return errors.New("key is not P-384 ECDSA")
		}
		if len(signature) != 96 {
			return errors.New("invalid ES384 signature length")
		}
		digest := sha512.Sum384(signingInput)
		r := new(big.Int).SetBytes(signature[:48])
		s := new(big.Int).SetBytes(signature[48:])
		if !ecdsa.Verify(ecKey, digest[:], r, s) {
			return errors.New("ES384 signature mismatch")
		}
		return nil

	case "EdDSA":
		edKey, ok := publicKey.(ed25519.PublicKey)
		if !ok {
			return errors.New("key is not Ed25519")
		}
		if !ed25519.Verify(edKey, signingInput, signature) {
			return errors.New("EdDSA signature mismatch")
		}
		return nil

	default:
		return fmt.Errorf("unsupported algorithm %q", alg)
	}
}

func evaluateTemporalClaims(claims map[string]any, nowUnix int64) []model.OIDCCheckResult {
	checks := make([]model.OIDCCheckResult, 0, 3)

	expValue, hasExp, expErr := numericClaim(claims, "exp")
	if !hasExp || expErr != nil {
		checks = append(checks, model.OIDCCheckResult{
			Name:   "exp",
			Passed: false,
			Detail: "JWT is missing a valid numeric exp claim",
		})
	} else if nowUnix > expValue+oidcClockSkewSeconds {
		checks = append(checks, model.OIDCCheckResult{
			Name:     "exp",
			Passed:   false,
			Expected: fmt.Sprintf("> %d", nowUnix-oidcClockSkewSeconds),
			Actual:   strconv.FormatInt(expValue, 10),
			Detail:   "JWT is expired",
		})
	} else {
		checks = append(checks, model.OIDCCheckResult{
			Name:   "exp",
			Passed: true,
			Actual: strconv.FormatInt(expValue, 10),
		})
	}

	if nbfValue, hasNbf, nbfErr := numericClaim(claims, "nbf"); hasNbf {
		if nbfErr != nil {
			checks = append(checks, model.OIDCCheckResult{
				Name:   "nbf",
				Passed: false,
				Detail: "JWT has invalid non-numeric nbf claim",
			})
		} else if nowUnix+oidcClockSkewSeconds < nbfValue {
			checks = append(checks, model.OIDCCheckResult{
				Name:     "nbf",
				Passed:   false,
				Expected: fmt.Sprintf("<= %d", nowUnix+oidcClockSkewSeconds),
				Actual:   strconv.FormatInt(nbfValue, 10),
				Detail:   "JWT is not yet valid (nbf in the future)",
			})
		} else {
			checks = append(checks, model.OIDCCheckResult{
				Name:   "nbf",
				Passed: true,
				Actual: strconv.FormatInt(nbfValue, 10),
			})
		}
	}

	if iatValue, hasIat, iatErr := numericClaim(claims, "iat"); hasIat {
		if iatErr != nil {
			checks = append(checks, model.OIDCCheckResult{
				Name:   "iat",
				Passed: false,
				Detail: "JWT has invalid non-numeric iat claim",
			})
		} else if iatValue > nowUnix+oidcClockSkewSeconds {
			checks = append(checks, model.OIDCCheckResult{
				Name:     "iat",
				Passed:   false,
				Expected: fmt.Sprintf("<= %d", nowUnix+oidcClockSkewSeconds),
				Actual:   strconv.FormatInt(iatValue, 10),
				Detail:   "JWT issued-at time (iat) is in the future",
			})
		} else {
			checks = append(checks, model.OIDCCheckResult{
				Name:   "iat",
				Passed: true,
				Actual: strconv.FormatInt(iatValue, 10),
			})
		}
	}

	return checks
}

func stringClaim(claims map[string]any, key string) (string, bool) {
	if claims == nil {
		return "", false
	}
	raw, exists := claims[key]
	if !exists || raw == nil {
		return "", false
	}
	str, ok := raw.(string)
	return str, ok
}

func audienceClaim(claims map[string]any) []string {
	if claims == nil {
		return nil
	}
	raw, exists := claims["aud"]
	if !exists || raw == nil {
		return nil
	}
	switch typed := raw.(type) {
	case string:
		if typed == "" {
			return nil
		}
		return []string{typed}
	case []string:
		return append([]string(nil), typed...)
	case []any:
		audiences := make([]string, 0, len(typed))
		for _, element := range typed {
			if str, ok := element.(string); ok {
				audiences = append(audiences, str)
			}
		}
		return audiences
	default:
		return nil
	}
}

func claimAsStrings(claims map[string]any, key string) ([]string, bool) {
	if claims == nil {
		return nil, false
	}
	raw, exists := claims[key]
	if !exists || raw == nil {
		return nil, false
	}
	switch typed := raw.(type) {
	case string:
		return []string{typed}, true
	case bool:
		return []string{strconv.FormatBool(typed)}, true
	case float64:
		return []string{strconv.FormatFloat(typed, 'f', -1, 64)}, true
	case int:
		return []string{strconv.Itoa(typed)}, true
	case int64:
		return []string{strconv.FormatInt(typed, 10)}, true
	case json.Number:
		return []string{typed.String()}, true
	case []string:
		return append([]string(nil), typed...), true
	case []any:
		values := make([]string, 0, len(typed))
		for _, element := range typed {
			values = append(values, fmt.Sprint(element))
		}
		return values, true
	default:
		return []string{fmt.Sprint(typed)}, true
	}
}

func numericClaim(claims map[string]any, key string) (int64, bool, error) {
	if claims == nil {
		return 0, false, nil
	}
	raw, exists := claims[key]
	if !exists || raw == nil {
		return 0, false, nil
	}
	switch typed := raw.(type) {
	case float64:
		return int64(typed), true, nil
	case int64:
		return typed, true, nil
	case int:
		return int64(typed), true, nil
	case json.Number:
		parsed, err := typed.Int64()
		if err != nil {
			floatVal, floatErr := typed.Float64()
			if floatErr != nil {
				return 0, true, err
			}
			return int64(floatVal), true, nil
		}
		return parsed, true, nil
	default:
		return 0, true, fmt.Errorf("claim %q is not numeric", key)
	}
}

func normalizeGitHubRefs(refs []string) []string {
	cleaned := trimNonEmpty(refs)
	result := make([]string, 0, len(cleaned))
	for _, ref := range cleaned {
		if strings.HasPrefix(ref, "refs/") || ref == "*" {
			result = append(result, ref)
		} else {
			result = append(result, "refs/heads/"+ref)
		}
	}
	return result
}

func normalizeGitHubWorkflowRef(repository, workflow string) string {
	if strings.Contains(workflow, "@") {
		return workflow
	}
	if repository != "" && !strings.HasPrefix(workflow, repository+"/") {
		trimmed := strings.TrimPrefix(workflow, "/")
		if !strings.Contains(trimmed, "/") {
			return repository + "/.github/workflows/" + trimmed + "@*"
		}
		return repository + "/" + trimmed + "@*"
	}
	return workflow + "@*"
}

func trimNonEmpty(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

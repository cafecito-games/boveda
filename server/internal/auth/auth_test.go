// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/model"
)

func TestTokenSignerSignVerifyAndSkew(t *testing.T) {
	t.Parallel()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	signer := NewTokenSigner(privateKey, publicKey)
	signer.now = func() time.Time { return now }

	identity := &model.Identity{
		ID:              "id-agent",
		Name:            "agent-local",
		IsAdmin:         false,
		TokenTTLSeconds: 600,
		MaxTTLSeconds:   3600,
	}

	token, issuedClaims, err := signer.IssueForIdentity(identity, "universal", model.ListenerWorkload, 15*time.Minute, 2*time.Hour)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(token, TokenPrefix), "expected token to start with %q, got %q", TokenPrefix, token)
	assert.NotEmpty(t, issuedClaims.JTI)
	assert.Equal(t, "id-agent", issuedClaims.Subject)

	verified, err := signer.Verify(token)
	require.NoError(t, err)
	assert.Equal(t, issuedClaims, verified)

	// Within 30s expiration skew should still pass.
	now = time.Unix(issuedClaims.ExpiresAt+25, 0).UTC()
	_, err = signer.Verify(token)
	require.NoError(t, err)

	// Beyond 30s skew must fail.
	now = time.Unix(issuedClaims.ExpiresAt+31, 0).UTC()
	_, err = signer.Verify(token)
	require.ErrorIs(t, err, model.ErrUnauthorized)

	// Tampered token must fail.
	now = time.Date(2026, 6, 1, 12, 1, 0, 0, time.UTC)
	tamperedSuffix := "AA"
	if strings.HasSuffix(token, tamperedSuffix) {
		tamperedSuffix = "QQ"
	}
	tampered := token[:len(token)-2] + tamperedSuffix
	require.NotEqual(t, token, tampered)
	_, err = signer.Verify(tampered)
	require.ErrorIs(t, err, model.ErrUnauthorized)

	// Different public key must fail.
	otherPublic, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	otherSigner := NewTokenSigner(otherPrivate, otherPublic)
	otherSigner.now = func() time.Time { return now }
	_, err = otherSigner.Verify(token)
	require.ErrorIs(t, err, model.ErrUnauthorized)

	// Missing prefix must fail.
	_, err = signer.Verify("not_a_boveda_token")
	require.ErrorIs(t, err, model.ErrUnauthorized)
}

func TestTokenSignerRenew(t *testing.T) {
	t.Parallel()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	signer := NewTokenSigner(privateKey, nil)
	signer.now = func() time.Time { return now }

	identity := &model.Identity{
		ID:              "id-worker",
		Name:            "worker-1",
		TokenTTLSeconds: 900,
		MaxTTLSeconds:   1800,
	}

	_, claims, err := signer.IssueForIdentity(identity, "universal", model.ListenerWorkload, 15*time.Minute, 2*time.Hour)
	require.NoError(t, err)

	// Renew 20 minutes later: exp must be capped at MaxExpiresAt (30 minutes from start).
	now = now.Add(20 * time.Minute)
	renewedToken, renewedClaims, err := signer.Renew(claims, identity, 15*time.Minute)
	require.NoError(t, err)
	assert.Equal(t, claims.MaxExpiresAt, renewedClaims.ExpiresAt)
	assert.NotEqual(t, claims.JTI, renewedClaims.JTI)
	_, err = signer.Verify(renewedToken)
	require.NoError(t, err)

	// At MaxExpiresAt renewal must fail.
	now = time.Unix(claims.MaxExpiresAt, 0).UTC()
	_, _, err = signer.Renew(renewedClaims, identity, 15*time.Minute)
	require.ErrorIs(t, err, model.ErrUnauthorized)

	// Disabled identity cannot renew.
	now = time.Date(2026, 6, 1, 12, 5, 0, 0, time.UTC)
	identity.Disabled = true
	_, _, err = signer.Renew(claims, identity, 15*time.Minute)
	require.ErrorIs(t, err, model.ErrUnauthorized)
}

func TestOIDCVerifierAllAlgorithmsAndKeyRotation(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ec256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ec384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rotatedEdPublic, rotatedEdPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	var jwksMutex sync.RWMutex
	activeKeys := []jwkRecord{
		rsaToJWK("rsa-1", &rsaKey.PublicKey),
		ecToJWK(t, "ec256-1", "P-256", &ec256Key.PublicKey),
		ecToJWK(t, "ec384-1", "P-384", &ec384Key.PublicKey),
		edToJWK("ed-1", edPublic),
	}

	var jwksHits atomic.Int32
	var serverURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(map[string]string{
			"issuer":   serverURL,
			"jwks_uri": serverURL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(writer http.ResponseWriter, _ *http.Request) {
		jwksHits.Add(1)
		jwksMutex.RLock()
		snapshot := append([]jwkRecord(nil), activeKeys...)
		jwksMutex.RUnlock()
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(jwksDocument{Keys: snapshot})
	})

	server := httptest.NewServer(mux)
	defer server.Close()
	serverURL = server.URL

	now := time.Date(2026, 6, 1, 15, 0, 0, 0, time.UTC)
	verifier := NewOIDCVerifier(server.Client(), OIDCEndpointPolicy{AllowInsecureHTTP: true})
	verifier.now = func() time.Time { return now }

	oidcConfig := model.OIDCConfig{
		Provider: "github",
		Issuer:   serverURL,
		Audience: "https://boveda.cafecito.games",
		Subject:  "repo:cafecito-games/uzir:*",
		Claims: map[string][]string{
			"repository":  {"cafecito-games/uzir"},
			"environment": {"production", "infrastructure-plan"},
		},
	}

	baseClaims := map[string]any{
		"iss":         serverURL,
		"aud":         []string{"other-aud", "https://boveda.cafecito.games"},
		"sub":         "repo:cafecito-games/uzir:environment:infrastructure-plan",
		"repository":  "cafecito-games/uzir",
		"environment": "infrastructure-plan",
		"iat":         now.Add(-10 * time.Second).Unix(),
		"nbf":         now.Add(-10 * time.Second).Unix(),
		"exp":         now.Add(5 * time.Minute).Unix(),
	}

	algorithmCases := []struct {
		name      string
		alg       string
		kid       string
		signerKey any
	}{
		{"RS256", "RS256", "rsa-1", rsaKey},
		{"RS384", "RS384", "rsa-1", rsaKey},
		{"RS512", "RS512", "rsa-1", rsaKey},
		{"ES256", "ES256", "ec256-1", ec256Key},
		{"ES384", "ES384", "ec384-1", ec384Key},
		{"EdDSA", "EdDSA", "ed-1", edPrivate},
	}

	for _, testCase := range algorithmCases {
		rawJWT := signTestJWT(t, testCase.alg, testCase.kid, testCase.signerKey, baseClaims)
		claims, checks, failureDetail, verifyErr := verifier.VerifyJWT(context.Background(), oidcConfig, rawJWT)
		require.NoError(t, verifyErr, "%s: VerifyJWT failed (detail=%q, checks=%+v)", testCase.name, failureDetail, checks)
		assert.Empty(t, failureDetail, "%s: expected empty failureDetail", testCase.name)
		assert.Equal(t, "cafecito-games/uzir", claims["repository"], "%s: unexpected claims", testCase.name)
	}

	// All 6 verifications should have used the single cached JWKS fetch.
	assert.Equal(t, int32(1), jwksHits.Load())

	// Rotate keys on the mock OIDC provider.
	jwksMutex.Lock()
	activeKeys = append(activeKeys, edToJWK("ed-2", rotatedEdPublic))
	jwksMutex.Unlock()

	rotatedJWT := signTestJWT(t, "EdDSA", "ed-2", rotatedEdPrivate, baseClaims)

	// Within 30s cooldown, unknown kid must not hammer JWKS endpoint.
	now = now.Add(10 * time.Second)
	_, _, _, verifyErr := verifier.VerifyJWT(context.Background(), oidcConfig, rotatedJWT)
	require.ErrorIs(t, verifyErr, model.ErrUnauthorized)
	assert.Equal(t, int32(1), jwksHits.Load())

	// After 30s cooldown, unknown kid triggers a single forced refresh and verifies cleanly.
	now = now.Add(25 * time.Second)
	_, _, _, verifyErr = verifier.VerifyJWT(context.Background(), oidcConfig, rotatedJWT)
	require.NoError(t, verifyErr)
	assert.Equal(t, int32(2), jwksHits.Load())

	// Expired JWT fails cleanly with safe failure detail.
	expiredClaims := map[string]any{
		"iss":         serverURL,
		"aud":         "https://boveda.cafecito.games",
		"sub":         "repo:cafecito-games/uzir:environment:production",
		"repository":  "cafecito-games/uzir",
		"environment": "staging",
		"exp":         now.Add(-120 * time.Second).Unix(),
	}
	expiredJWT := signTestJWT(t, "EdDSA", "ed-2", rotatedEdPrivate, expiredClaims)
	_, checks, failureDetail, verifyErr := verifier.VerifyJWT(context.Background(), oidcConfig, expiredJWT)
	require.ErrorIs(t, verifyErr, model.ErrUnauthorized)
	assert.Contains(t, failureDetail, "expired")
	assert.Contains(t, failureDetail, "environment")
	assert.NotContains(t, failureDetail, expiredJWT)
	assert.NotEmpty(t, checks)

	// Unsupported alg "none" is rejected fail-closed.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	nonePayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"x"}`))
	noneJWT := noneHeader + "." + nonePayload + ".sig"
	_, _, _, verifyErr = verifier.VerifyJWT(context.Background(), oidcConfig, noneJWT)
	require.ErrorIs(t, verifyErr, model.ErrUnauthorized)
}

func TestSimulateClaimsBuildGitHubConfigAndSnippets(t *testing.T) {
	t.Parallel()

	// Empty repo rejected unless AllowBroad=true.
	_, err := BuildGitHubOIDCConfig(GitHubOIDCOptions{})
	require.ErrorIs(t, err, model.ErrInvalidInput)
	_, err = BuildGitHubOIDCConfig(GitHubOIDCOptions{Repo: "no-slash"})
	require.ErrorIs(t, err, model.ErrInvalidInput)

	broadConfig, err := BuildGitHubOIDCConfig(GitHubOIDCOptions{
		AllowBroad: true,
		Audience:   "https://boveda.example.com",
	})
	require.NoError(t, err)
	assert.Equal(t, GitHubOIDCIssuer, broadConfig.Issuer)

	githubConfig, err := BuildGitHubOIDCConfig(GitHubOIDCOptions{
		Repo:         "cafecito-games/uzir",
		Refs:         []string{"main", "refs/tags/v*"},
		Environments: []string{"production", "infrastructure-plan"},
		Workflow:     "deploy.yml",
		Audience:     "https://boveda.cafecito.games",
	})
	require.NoError(t, err)

	allowed, checks := SimulateClaims(*githubConfig, map[string]any{
		"iss":              GitHubOIDCIssuer,
		"aud":              "https://boveda.cafecito.games",
		"repository":       "cafecito-games/uzir",
		"ref":              "refs/heads/main",
		"environment":      "production",
		"job_workflow_ref": "cafecito-games/uzir/.github/workflows/deploy.yml@refs/heads/main",
	})
	assert.True(t, allowed, "expected SimulateClaims to allow matching GitHub claims, checks=%+v", checks)

	allowed, checks = SimulateClaims(*githubConfig, map[string]any{
		"iss":              GitHubOIDCIssuer,
		"aud":              "https://boveda.cafecito.games",
		"repository":       "cafecito-games/uzir",
		"ref":              "refs/heads/feature",
		"environment":      "production",
		"job_workflow_ref": "cafecito-games/uzir/.github/workflows/deploy.yml@refs/heads/feature",
	})
	assert.False(t, allowed, "expected SimulateClaims to reject mismatched ref, checks=%+v", checks)

	identity := model.Identity{
		ID:       "id-gh-deploy",
		Name:     "uzir-deploy-ci",
		AuthType: model.AuthTypeOIDC,
		OIDC:     githubConfig,
	}

	for _, format := range []string{"github-actions", "github-actions-cli", "github-actions-curl", "universal-cli"} {
		snippet, snippetErr := GenerateSnippet(identity, "https://boveda.cafecito.games/", format)
		require.NoError(t, snippetErr)
		assert.Contains(t, snippet, "id-gh-deploy")
		assert.Contains(t, snippet, "https://boveda.cafecito.games")
		switch format {
		case "github-actions":
			assert.Contains(t, snippet, "uses: cafecito-games/boveda/action@action/v1")
			assert.Contains(t, snippet, "id-token: write")
			assert.Contains(t, snippet, "identity-id: \"id-gh-deploy\"")
			assert.NotContains(t, snippet, "audience:")
		case "github-actions-cli":
			assert.Contains(t, snippet, "boveda auth login --oidc --out-file")
			assert.Contains(t, snippet, "BOVEDA_TOKEN_FILE=")
		case "github-actions-curl":
			assert.Contains(t, snippet, "/v1/auth/oidc/login")
		case "universal-cli":
			assert.Contains(t, snippet, "boveda auth login")
			assert.Contains(t, snippet, "--save-profile")
		}
	}

	customAudienceIdentity := identity
	customAudienceOIDC := *githubConfig
	customAudienceOIDC.Audience = "boveda-prod-audience"
	customAudienceIdentity.OIDC = &customAudienceOIDC
	customSnippet, customErr := GenerateSnippet(customAudienceIdentity, "https://boveda.cafecito.games", "github-actions")
	require.NoError(t, customErr)
	assert.Contains(t, customSnippet, `audience: "boveda-prod-audience"`)

	_, snippetErr := GenerateSnippet(identity, "https://boveda.cafecito.games", "unknown")
	require.ErrorIs(t, snippetErr, model.ErrInvalidInput)
}

func TestTailscaleWhoIsVerifier(t *testing.T) {
	t.Parallel()

	t.Run("disabled verifier rejects", func(t *testing.T) {
		t.Parallel()
		verifier := NewTailscaleWhoIsVerifier(config.TailscaleWhoIsConfig{Enabled: false})
		assert.False(t, verifier.Enabled())
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		_, err := verifier.VerifyRequest(context.Background(), request)
		require.ErrorIs(t, err, model.ErrUnauthorized)
	})

	t.Run("trusted proxy headers", func(t *testing.T) {
		t.Parallel()
		verifier := NewTailscaleWhoIsVerifier(config.TailscaleWhoIsConfig{
			Enabled:           true,
			TrustProxyHeaders: true,
			TrustedProxyCIDRs: []string{"127.0.0.1/32"},
			AllowedLogins:     []string{"christian@cafecito.games"},
		})

		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		request.RemoteAddr = "127.0.0.1:41234"
		request.Header.Set("Tailscale-User-Login", "Christian@Cafecito.Games")
		request.Header.Set("Tailscale-User-Name", "Christian")

		peer, err := verifier.VerifyRequest(context.Background(), request)
		require.NoError(t, err)
		assert.Equal(t, "proxy_header", peer.Source)
		assert.Equal(t, "Christian", peer.DisplayName)

		deniedRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		deniedRequest.RemoteAddr = "127.0.0.1:41235"
		deniedRequest.Header.Set("Tailscale-User-Login", "intruder@example.com")
		_, err = verifier.VerifyRequest(context.Background(), deniedRequest)
		require.ErrorIs(t, err, model.ErrForbidden)
	})

	t.Run("proxy headers from an untrusted peer are rejected", func(t *testing.T) {
		t.Parallel()
		verifier := NewTailscaleWhoIsVerifier(config.TailscaleWhoIsConfig{
			Enabled:           true,
			TrustProxyHeaders: true,
			TrustedProxyCIDRs: []string{"100.64.0.1/32"},
			AllowedLogins:     []string{"christian@cafecito.games"},
		})

		// An allowed login presented by a caller that did not come through the proxy
		// must never authenticate, even from loopback on the same host.
		for _, remoteAddr := range []string{"127.0.0.1:41234", "[::1]:41234", "192.0.2.10:41234", ""} {
			request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
			request.RemoteAddr = remoteAddr
			request.Header.Set("Tailscale-User-Login", "christian@cafecito.games")
			_, err := verifier.VerifyRequest(context.Background(), request)
			require.ErrorIs(t, err, model.ErrUnauthorized, "remote address %q", remoteAddr)
		}

		// The configured proxy address still works.
		trusted := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		trusted.RemoteAddr = "100.64.0.1:41234"
		trusted.Header.Set("Tailscale-User-Login", "christian@cafecito.games")
		peer, err := verifier.VerifyRequest(context.Background(), trusted)
		require.NoError(t, err)
		assert.Equal(t, "proxy_header", peer.Source)
	})

	t.Run("unparseable trusted proxy entries fail closed", func(t *testing.T) {
		t.Parallel()
		verifier := NewTailscaleWhoIsVerifier(config.TailscaleWhoIsConfig{
			Enabled:           true,
			TrustProxyHeaders: true,
			TrustedProxyCIDRs: []string{"not-an-address"},
			AllowedLogins:     []string{"christian@cafecito.games"},
		})

		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		request.RemoteAddr = "127.0.0.1:41234"
		request.Header.Set("Tailscale-User-Login", "christian@cafecito.games")
		_, err := verifier.VerifyRequest(context.Background(), request)
		require.ErrorIs(t, err, model.ErrUnauthorized)
	})

	t.Run("unix socket localapi whois", func(t *testing.T) {
		t.Parallel()

		socketDir, err := os.MkdirTemp("", "bvd-ts-*")
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
		socketPath := filepath.Join(socketDir, "ts.sock")
		listener, err := net.Listen("unix", socketPath)
		require.NoError(t, err)
		defer func() { _ = listener.Close() }()

		mux := http.NewServeMux()
		mux.HandleFunc("/localapi/v0/whois", func(writer http.ResponseWriter, request *http.Request) {
			addr := request.URL.Query().Get("addr")
			writer.Header().Set("Content-Type", "application/json")
			switch addr {
			case "100.64.0.10:51234":
				_, _ = writer.Write([]byte(`{"Node":{"Name":"latte.tailnet.ts.net.","Tags":[]},"UserProfile":{"LoginName":"christian@cafecito.games","DisplayName":"Christian"}}`))
			case "100.64.0.20:51234":
				_, _ = writer.Write([]byte(`{"Node":{"Name":"ops.tailnet.ts.net.","Tags":["tag:admin"]},"UserProfile":{"LoginName":"tagged-devices"}}`))
			case "100.64.0.99:51234":
				_, _ = writer.Write([]byte(`{"Node":{"Name":"guest.tailnet.ts.net.","Tags":["tag:guest"]},"UserProfile":{"LoginName":"guest@example.com"}}`))
			default:
				http.Error(writer, "not found", http.StatusNotFound)
			}
		})

		httpServer := &http.Server{Handler: mux}
		go func() {
			_ = httpServer.Serve(listener)
		}()
		defer func() { _ = httpServer.Close() }()

		verifier := NewTailscaleWhoIsVerifier(config.TailscaleWhoIsConfig{
			Enabled:           true,
			SocketPath:        socketPath,
			TrustProxyHeaders: false,
			AllowedLogins:     []string{"christian@cafecito.games", "tag:admin"},
		})

		// Allowed user login via Unix socket (even if spoofed proxy header is sent, it must be ignored).
		reqUser := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		reqUser.RemoteAddr = "100.64.0.10:51234"
		reqUser.Header.Set("Tailscale-User-Login", "spoofed@example.com")
		peer, err := verifier.VerifyRequest(context.Background(), reqUser)
		require.NoError(t, err)
		assert.Equal(t, "localapi", peer.Source)
		assert.Equal(t, "christian@cafecito.games", peer.LoginName)
		assert.Equal(t, "latte.tailnet.ts.net.", peer.NodeName)

		// Allowed tag match via Unix socket.
		reqTag := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		reqTag.RemoteAddr = "100.64.0.20:51234"
		peer, err = verifier.VerifyRequest(context.Background(), reqTag)
		require.NoError(t, err)
		assert.Equal(t, []string{"tag:admin"}, peer.Tags)

		// Disallowed peer returns ErrForbidden.
		reqDenied := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		reqDenied.RemoteAddr = "100.64.0.99:51234"
		_, err = verifier.VerifyRequest(context.Background(), reqDenied)
		require.ErrorIs(t, err, model.ErrForbidden)

		// Unknown address returns ErrUnauthorized.
		reqUnknown := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		reqUnknown.RemoteAddr = "127.0.0.1:12345"
		_, err = verifier.VerifyRequest(context.Background(), reqUnknown)
		require.ErrorIs(t, err, model.ErrUnauthorized)
	})
}

func signTestJWT(t *testing.T, alg, kid string, key any, claims map[string]any) string {
	t.Helper()

	headerJSON, err := json.Marshal(map[string]string{
		"alg": alg,
		"kid": kid,
		"typ": "JWT",
	})
	require.NoError(t, err)
	payloadJSON, err := json.Marshal(claims)
	require.NoError(t, err)

	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := []byte(encodedHeader + "." + encodedPayload)

	var signature []byte
	switch alg {
	case "RS256":
		digest := sha256.Sum256(signingInput)
		signature, err = rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), crypto.SHA256, digest[:])
	case "RS384":
		digest := sha512.Sum384(signingInput)
		signature, err = rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), crypto.SHA384, digest[:])
	case "RS512":
		digest := sha512.Sum512(signingInput)
		signature, err = rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), crypto.SHA512, digest[:])
	case "ES256":
		digest := sha256.Sum256(signingInput)
		r, s, signErr := ecdsa.Sign(rand.Reader, key.(*ecdsa.PrivateKey), digest[:])
		err = signErr
		if err == nil {
			signature = encodeECDSASignature(r, s, 32)
		}
	case "ES384":
		digest := sha512.Sum384(signingInput)
		r, s, signErr := ecdsa.Sign(rand.Reader, key.(*ecdsa.PrivateKey), digest[:])
		err = signErr
		if err == nil {
			signature = encodeECDSASignature(r, s, 48)
		}
	case "EdDSA":
		signature = ed25519.Sign(key.(ed25519.PrivateKey), signingInput)
	default:
		require.Failf(t, "unsupported test alg", "unsupported test alg %q", alg)
	}
	require.NoError(t, err)

	return encodedHeader + "." + encodedPayload + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func encodeECDSASignature(r, s *big.Int, partLength int) []byte {
	output := make([]byte, partLength*2)
	r.FillBytes(output[:partLength])
	s.FillBytes(output[partLength:])
	return output
}

func rsaToJWK(kid string, publicKey *rsa.PublicKey) jwkRecord {
	exponentBytes := big.NewInt(int64(publicKey.E)).Bytes()
	return jwkRecord{
		Kty: "RSA",
		Use: "sig",
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(publicKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(exponentBytes),
	}
}

func ecToJWK(t *testing.T, kid, curveName string, publicKey *ecdsa.PublicKey) jwkRecord {
	t.Helper()
	raw, err := publicKey.Bytes()
	require.NoError(t, err)
	coordLen := (len(raw) - 1) / 2
	xBytes := raw[1 : 1+coordLen]
	yBytes := raw[1+coordLen:]
	return jwkRecord{
		Kty: "EC",
		Use: "sig",
		Kid: kid,
		Crv: curveName,
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	}
}

func edToJWK(kid string, publicKey ed25519.PublicKey) jwkRecord {
	return jwkRecord{
		Kty: "OKP",
		Use: "sig",
		Kid: kid,
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(publicKey),
	}
}

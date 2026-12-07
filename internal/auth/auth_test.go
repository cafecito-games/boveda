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
	"errors"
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

	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/internal/model"
)

func TestTokenSignerSignVerifyAndSkew(t *testing.T) {
	t.Parallel()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}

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
	if err != nil {
		t.Fatalf("IssueForIdentity: %v", err)
	}
	if !strings.HasPrefix(token, TokenPrefix) {
		t.Fatalf("expected token to start with %q, got %q", TokenPrefix, token)
	}
	if issuedClaims.JTI == "" || issuedClaims.Subject != "id-agent" {
		t.Fatalf("unexpected issued claims: %+v", issuedClaims)
	}

	verified, err := signer.Verify(token)
	if err != nil {
		t.Fatalf("Verify valid token: %v", err)
	}
	if verified != issuedClaims {
		t.Fatalf("verified claims mismatch: got %+v, want %+v", verified, issuedClaims)
	}

	// Within 30s expiration skew should still pass.
	now = time.Unix(issuedClaims.ExpiresAt+25, 0).UTC()
	if _, err := signer.Verify(token); err != nil {
		t.Fatalf("expected token within 30s skew to verify, got %v", err)
	}

	// Beyond 30s skew must fail.
	now = time.Unix(issuedClaims.ExpiresAt+31, 0).UTC()
	if _, err := signer.Verify(token); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for expired token, got %v", err)
	}

	// Tampered token must fail.
	now = time.Date(2026, 6, 1, 12, 1, 0, 0, time.UTC)
	tampered := token[:len(token)-2] + "AA"
	if _, err := signer.Verify(tampered); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for tampered token, got %v", err)
	}

	// Different public key must fail.
	otherPublic, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other ed25519 key: %v", err)
	}
	otherSigner := NewTokenSigner(otherPrivate, otherPublic)
	otherSigner.now = func() time.Time { return now }
	if _, err := otherSigner.Verify(token); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong key, got %v", err)
	}

	// Missing prefix must fail.
	if _, err := signer.Verify("not_a_boveda_token"); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for missing prefix, got %v", err)
	}
}

func TestTokenSignerRenew(t *testing.T) {
	t.Parallel()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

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
	if err != nil {
		t.Fatalf("IssueForIdentity: %v", err)
	}

	// Renew 20 minutes later: exp must be capped at MaxExpiresAt (30 minutes from start).
	now = now.Add(20 * time.Minute)
	renewedToken, renewedClaims, err := signer.Renew(claims, identity, 15*time.Minute)
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if renewedClaims.ExpiresAt != claims.MaxExpiresAt {
		t.Fatalf("expected renewed exp capped at %d, got %d", claims.MaxExpiresAt, renewedClaims.ExpiresAt)
	}
	if renewedClaims.JTI == claims.JTI {
		t.Fatalf("expected renewed token to have a fresh JTI")
	}
	if _, err := signer.Verify(renewedToken); err != nil {
		t.Fatalf("Verify renewed token: %v", err)
	}

	// At MaxExpiresAt renewal must fail.
	now = time.Unix(claims.MaxExpiresAt, 0).UTC()
	if _, _, err := signer.Renew(renewedClaims, identity, 15*time.Minute); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized at max_exp, got %v", err)
	}

	// Disabled identity cannot renew.
	now = time.Date(2026, 6, 1, 12, 5, 0, 0, time.UTC)
	identity.Disabled = true
	if _, _, err := signer.Renew(claims, identity, 15*time.Minute); !errors.Is(err, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for disabled identity, got %v", err)
	}
}

func TestOIDCVerifierAllAlgorithmsAndKeyRotation(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ec256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	ec384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	rotatedEdPublic, rotatedEdPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate rotated Ed25519 key: %v", err)
	}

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
	verifier := NewOIDCVerifier(server.Client())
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
		if verifyErr != nil {
			t.Fatalf("%s: VerifyJWT failed: %v (detail=%q, checks=%+v)", testCase.name, verifyErr, failureDetail, checks)
		}
		if failureDetail != "" {
			t.Fatalf("%s: expected empty failureDetail, got %q", testCase.name, failureDetail)
		}
		if claims["repository"] != "cafecito-games/uzir" {
			t.Fatalf("%s: unexpected claims: %+v", testCase.name, claims)
		}
	}

	// All 6 verifications should have used the single cached JWKS fetch.
	if got := jwksHits.Load(); got != 1 {
		t.Fatalf("expected 1 JWKS fetch from cache, got %d", got)
	}

	// Rotate keys on the mock OIDC provider.
	jwksMutex.Lock()
	activeKeys = append(activeKeys, edToJWK("ed-2", rotatedEdPublic))
	jwksMutex.Unlock()

	rotatedJWT := signTestJWT(t, "EdDSA", "ed-2", rotatedEdPrivate, baseClaims)

	// Within 30s cooldown, unknown kid must not hammer JWKS endpoint.
	now = now.Add(10 * time.Second)
	if _, _, _, verifyErr := verifier.VerifyJWT(context.Background(), oidcConfig, rotatedJWT); !errors.Is(verifyErr, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized during JWKS refresh cooldown, got %v", verifyErr)
	}
	if got := jwksHits.Load(); got != 1 {
		t.Fatalf("expected JWKS refresh rate-limited to 1 hit, got %d", got)
	}

	// After 30s cooldown, unknown kid triggers a single forced refresh and verifies cleanly.
	now = now.Add(25 * time.Second)
	if _, _, _, verifyErr := verifier.VerifyJWT(context.Background(), oidcConfig, rotatedJWT); verifyErr != nil {
		t.Fatalf("expected rotated key verification to succeed after cooldown, got %v", verifyErr)
	}
	if got := jwksHits.Load(); got != 2 {
		t.Fatalf("expected 2 JWKS hits after key rotation refresh, got %d", got)
	}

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
	if !errors.Is(verifyErr, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for expired/mismatched JWT, got %v", verifyErr)
	}
	if !strings.Contains(failureDetail, "expired") || !strings.Contains(failureDetail, "environment") {
		t.Fatalf("expected detailed failure reason covering exp and environment, got %q", failureDetail)
	}
	if strings.Contains(failureDetail, expiredJWT) {
		t.Fatalf("failureDetail must never contain raw JWT")
	}
	if len(checks) == 0 {
		t.Fatalf("expected detailed checks slice")
	}

	// Unsupported alg "none" is rejected fail-closed.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	nonePayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"x"}`))
	noneJWT := noneHeader + "." + nonePayload + ".sig"
	if _, _, _, verifyErr := verifier.VerifyJWT(context.Background(), oidcConfig, noneJWT); !errors.Is(verifyErr, model.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for alg=none, got %v", verifyErr)
	}
}

func TestSimulateClaimsBuildGitHubConfigAndSnippets(t *testing.T) {
	t.Parallel()

	// Empty repo rejected unless AllowBroad=true.
	if _, err := BuildGitHubOIDCConfig(GitHubOIDCOptions{}); !errors.Is(err, model.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty repo without AllowBroad, got %v", err)
	}
	if _, err := BuildGitHubOIDCConfig(GitHubOIDCOptions{Repo: "no-slash"}); !errors.Is(err, model.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid repo format, got %v", err)
	}

	broadConfig, err := BuildGitHubOIDCConfig(GitHubOIDCOptions{
		AllowBroad: true,
		Audience:   "https://boveda.example.com",
	})
	if err != nil {
		t.Fatalf("BuildGitHubOIDCConfig(AllowBroad): %v", err)
	}
	if broadConfig.Issuer != GitHubOIDCIssuer {
		t.Fatalf("expected issuer %q, got %q", GitHubOIDCIssuer, broadConfig.Issuer)
	}

	githubConfig, err := BuildGitHubOIDCConfig(GitHubOIDCOptions{
		Repo:         "cafecito-games/uzir",
		Refs:         []string{"main", "refs/tags/v*"},
		Environments: []string{"production", "infrastructure-plan"},
		Workflow:     "deploy.yml",
		Audience:     "https://boveda.cafecito.games",
	})
	if err != nil {
		t.Fatalf("BuildGitHubOIDCConfig: %v", err)
	}

	allowed, checks := SimulateClaims(*githubConfig, map[string]any{
		"iss":              GitHubOIDCIssuer,
		"aud":              "https://boveda.cafecito.games",
		"repository":       "cafecito-games/uzir",
		"ref":              "refs/heads/main",
		"environment":      "production",
		"job_workflow_ref": "cafecito-games/uzir/.github/workflows/deploy.yml@refs/heads/main",
	})
	if !allowed {
		t.Fatalf("expected SimulateClaims to allow matching GitHub claims, checks=%+v", checks)
	}

	allowed, checks = SimulateClaims(*githubConfig, map[string]any{
		"iss":              GitHubOIDCIssuer,
		"aud":              "https://boveda.cafecito.games",
		"repository":       "cafecito-games/uzir",
		"ref":              "refs/heads/feature",
		"environment":      "production",
		"job_workflow_ref": "cafecito-games/uzir/.github/workflows/deploy.yml@refs/heads/feature",
	})
	if allowed {
		t.Fatalf("expected SimulateClaims to reject mismatched ref, checks=%+v", checks)
	}

	identity := model.Identity{
		ID:       "id-gh-deploy",
		Name:     "uzir-deploy-ci",
		AuthType: model.AuthTypeOIDC,
		OIDC:     githubConfig,
	}

	for _, format := range []string{"github-actions", "github-actions-curl", "universal-cli"} {
		snippet, snippetErr := GenerateSnippet(identity, "https://boveda.cafecito.games/", format)
		if snippetErr != nil {
			t.Fatalf("GenerateSnippet(%q): %v", format, snippetErr)
		}
		if !strings.Contains(snippet, "id-gh-deploy") || !strings.Contains(snippet, "https://boveda.cafecito.games") {
			t.Fatalf("snippet %q missing expected identity or URL:\n%s", format, snippet)
		}
	}

	if _, snippetErr := GenerateSnippet(identity, "https://boveda.cafecito.games", "unknown"); !errors.Is(snippetErr, model.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unknown snippet format, got %v", snippetErr)
	}
}

func TestTailscaleWhoIsVerifier(t *testing.T) {
	t.Parallel()

	t.Run("disabled verifier rejects", func(t *testing.T) {
		t.Parallel()
		verifier := NewTailscaleWhoIsVerifier(config.TailscaleWhoIsConfig{Enabled: false})
		if verifier.Enabled() {
			t.Fatalf("expected Enabled() == false")
		}
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		if _, err := verifier.VerifyRequest(context.Background(), request); !errors.Is(err, model.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized when disabled, got %v", err)
		}
	})

	t.Run("trusted proxy headers", func(t *testing.T) {
		t.Parallel()
		verifier := NewTailscaleWhoIsVerifier(config.TailscaleWhoIsConfig{
			Enabled:           true,
			TrustProxyHeaders: true,
			AllowedLogins:     []string{"christian@cafecito.games"},
		})

		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		request.Header.Set("Tailscale-User-Login", "Christian@Cafecito.Games")
		request.Header.Set("Tailscale-User-Name", "Christian")

		peer, err := verifier.VerifyRequest(context.Background(), request)
		if err != nil {
			t.Fatalf("VerifyRequest allowed header: %v", err)
		}
		if peer.Source != "proxy_header" || peer.DisplayName != "Christian" {
			t.Fatalf("unexpected peer: %+v", peer)
		}

		deniedRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		deniedRequest.Header.Set("Tailscale-User-Login", "intruder@example.com")
		if _, err := verifier.VerifyRequest(context.Background(), deniedRequest); !errors.Is(err, model.ErrForbidden) {
			t.Fatalf("expected ErrForbidden for disallowed login, got %v", err)
		}
	})

	t.Run("unix socket localapi whois", func(t *testing.T) {
		t.Parallel()

		socketDir, err := os.MkdirTemp("", "bvd-ts-*")
		if err != nil {
			t.Fatalf("create socket dir: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
		socketPath := filepath.Join(socketDir, "ts.sock")
		listener, err := net.Listen("unix", socketPath)
		if err != nil {
			t.Fatalf("listen unix socket: %v", err)
		}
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
		if err != nil {
			t.Fatalf("VerifyRequest localapi user: %v", err)
		}
		if peer.Source != "localapi" || peer.LoginName != "christian@cafecito.games" || peer.NodeName != "latte.tailnet.ts.net." {
			t.Fatalf("unexpected localapi user peer: %+v", peer)
		}

		// Allowed tag match via Unix socket.
		reqTag := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		reqTag.RemoteAddr = "100.64.0.20:51234"
		peer, err = verifier.VerifyRequest(context.Background(), reqTag)
		if err != nil {
			t.Fatalf("VerifyRequest localapi tag: %v", err)
		}
		if len(peer.Tags) != 1 || peer.Tags[0] != "tag:admin" {
			t.Fatalf("unexpected localapi tag peer: %+v", peer)
		}

		// Disallowed peer returns ErrForbidden.
		reqDenied := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		reqDenied.RemoteAddr = "100.64.0.99:51234"
		if _, err := verifier.VerifyRequest(context.Background(), reqDenied); !errors.Is(err, model.ErrForbidden) {
			t.Fatalf("expected ErrForbidden for disallowed localapi peer, got %v", err)
		}

		// Unknown address returns ErrUnauthorized.
		reqUnknown := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8444/v1/admin/status", nil)
		reqUnknown.RemoteAddr = "127.0.0.1:12345"
		if _, err := verifier.VerifyRequest(context.Background(), reqUnknown); !errors.Is(err, model.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized for non-tailscale address, got %v", err)
		}
	})
}

func signTestJWT(t *testing.T, alg, kid string, key any, claims map[string]any) string {
	t.Helper()

	headerJSON, err := json.Marshal(map[string]string{
		"alg": alg,
		"kid": kid,
		"typ": "JWT",
	})
	if err != nil {
		t.Fatalf("marshal jwt header: %v", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal jwt payload: %v", err)
	}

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
		t.Fatalf("unsupported test alg %q", alg)
	}
	if err != nil {
		t.Fatalf("sign %s jwt: %v", alg, err)
	}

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
	if err != nil {
		t.Fatalf("encode EC public key: %v", err)
	}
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

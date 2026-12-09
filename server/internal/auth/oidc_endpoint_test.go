// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/model"
)

func TestOIDCEndpointPolicyRejectsUnsafeURLs(t *testing.T) {
	t.Parallel()

	strict := OIDCEndpointPolicy{}
	for _, raw := range []string{
		"",
		"http://idp.example.com",
		"ftp://idp.example.com",
		"file:///etc/passwd",
		"https://",
		"https://user:pass@idp.example.com",
		"https://idp.example.com/#fragment",
		"not a url at all",
	} {
		_, err := strict.ValidateEndpointURL("oidc.issuer", raw)
		require.Error(t, err, "issuer %q should be rejected", raw)
	}

	parsed, err := strict.ValidateEndpointURL("oidc.issuer", "https://token.actions.githubusercontent.com")
	require.NoError(t, err)
	assert.Equal(t, "token.actions.githubusercontent.com", parsed.Host)

	// Development mode relaxes only the scheme requirement.
	development := OIDCEndpointPolicy{AllowInsecureHTTP: true}
	_, err = development.ValidateEndpointURL("oidc.issuer", "http://127.0.0.1:8080")
	require.NoError(t, err)
	_, err = development.ValidateEndpointURL("oidc.issuer", "ftp://idp.example.com")
	require.Error(t, err)
}

func TestOIDCDialGuardBlocksLinkLocalAndMetadata(t *testing.T) {
	t.Parallel()

	// Blocked after name resolution, so a hostname resolving here is refused too.
	for _, address := range []string{
		"169.254.169.254:80",
		"169.254.1.1:443",
		"[fe80::1]:443",
		"[fd00:ec2::254]:80",
		"0.0.0.0:80",
		"224.0.0.1:80",
		"[::ffff:169.254.169.254]:80",
	} {
		require.Error(t, checkOIDCDialAddress(address), "destination %q should be blocked", address)
	}

	// Private and loopback destinations stay reachable for self-hosted providers.
	for _, address := range []string{
		"127.0.0.1:8443",
		"10.1.2.3:443",
		"192.168.1.10:443",
		"172.16.0.5:443",
		"[::1]:8443",
		"93.184.216.34:443",
	} {
		require.NoError(t, checkOIDCDialAddress(address), "destination %q should be allowed", address)
	}
}

func TestOIDCRedirectsStayOnOrigin(t *testing.T) {
	t.Parallel()

	policy := OIDCEndpointPolicy{}
	origin := httptest.NewRequest(http.MethodGet, "https://idp.example.com/.well-known/openid-configuration", nil)

	sameOrigin := httptest.NewRequest(http.MethodGet, "https://idp.example.com/other", nil)
	require.NoError(t, checkOIDCRedirect(policy, sameOrigin, []*http.Request{origin}))

	crossOrigin := httptest.NewRequest(http.MethodGet, "https://attacker.example.net/other", nil)
	require.Error(t, checkOIDCRedirect(policy, crossOrigin, []*http.Request{origin}))

	downgraded := httptest.NewRequest(http.MethodGet, "http://idp.example.com/other", nil)
	require.Error(t, checkOIDCRedirect(policy, downgraded, []*http.Request{origin}))

	tooMany := []*http.Request{origin, origin, origin}
	require.Error(t, checkOIDCRedirect(policy, sameOrigin, tooMany))
}

func TestOIDCDiscoveryRequiresHTTPSAndMatchingIssuer(t *testing.T) {
	t.Parallel()

	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	var declaredIssuer string
	var issuerServer *httptest.Server
	issuerServer = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/.well-known/openid-configuration":
			issuer := declaredIssuer
			if issuer == "" {
				issuer = issuerServer.URL
			}
			_ = json.NewEncoder(writer).Encode(map[string]string{
				"issuer":   issuer,
				"jwks_uri": issuerServer.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(writer).Encode(jwksDocument{Keys: []jwkRecord{{
				Kty: "OKP",
				Use: "sig",
				Alg: "EdDSA",
				Kid: "kid-1",
				Crv: "Ed25519",
				X:   base64.RawURLEncoding.EncodeToString(publicKey),
			}}})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer issuerServer.Close()

	// A plaintext issuer is refused unless the deployment opts into development mode.
	strict := NewOIDCVerifier(issuerServer.Client(), OIDCEndpointPolicy{})
	_, err = strict.discoverJWKSURL(context.Background(), issuerServer.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must use https")

	development := NewOIDCVerifier(issuerServer.Client(), OIDCEndpointPolicy{AllowInsecureHTTP: true})
	jwksURL, err := development.discoverJWKSURL(context.Background(), issuerServer.URL)
	require.NoError(t, err)
	assert.Equal(t, issuerServer.URL+"/jwks", jwksURL)

	// Metadata that claims a different issuer must not be used to resolve signing keys.
	declaredIssuer = "https://someone-else.example.com"
	_, err = development.discoverJWKSURL(context.Background(), issuerServer.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "issuer mismatch")
}

func TestOIDCConfiguredJWKSURLMustPassPolicy(t *testing.T) {
	t.Parallel()

	verifier := NewOIDCVerifier(nil, OIDCEndpointPolicy{})
	err := verifier.ValidateEndpoints("https://idp.example.com", "http://idp.example.com/jwks")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "oidc.jwks_url")

	require.NoError(t, verifier.ValidateEndpoints("https://idp.example.com", "https://idp.example.com/jwks"))
	require.NoError(t, verifier.ValidateEndpoints("https://idp.example.com", ""))

	// The same check applies on the key-resolution path, before any request is made.
	_, err = verifier.fetchAndCacheJWKS(context.Background(), "cache-key", model.OIDCConfig{
		Issuer:  "https://idp.example.com",
		JWKSURL: "http://idp.example.com/jwks",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must use https")
}

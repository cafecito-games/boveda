// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package auth

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const maxOIDCRedirects = 3

// blockedOIDCPrefixes are destinations that no legitimate OIDC provider occupies and
// that commonly expose unauthenticated infrastructure credentials. They are rejected
// after name resolution, for every connection attempt, so a hostname that resolves
// differently on a later lookup cannot reach them either.
//
// Private and loopback ranges are deliberately NOT blocked: a self-hosted identity
// provider on the operator's own network is a supported deployment.
var blockedOIDCPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),    // IPv4 link-local, including cloud metadata
	netip.MustParsePrefix("fe80::/10"),         // IPv6 link-local
	netip.MustParsePrefix("fd00:ec2::254/128"), // AWS IMDS over IPv6
	netip.MustParsePrefix("0.0.0.0/8"),         // "this host on this network"
	netip.MustParsePrefix("224.0.0.0/4"),       // IPv4 multicast
	netip.MustParsePrefix("ff00::/8"),          // IPv6 multicast
}

// OIDCEndpointPolicy governs which discovery and JWKS destinations a verifier may contact.
type OIDCEndpointPolicy struct {
	// AllowInsecureHTTP permits plaintext http:// issuer and JWKS URLs. It exists for
	// development and tests; production deployments leave it false so provider metadata
	// and signing keys cannot be read or rewritten in transit.
	AllowInsecureHTTP bool
}

// ValidateEndpointURL parses raw and reports whether it is an acceptable OIDC
// discovery or JWKS destination under the policy.
func (p OIDCEndpointPolicy) ValidateEndpointURL(field, raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%s is required", field)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%s %q is not a valid URL", field, raw)
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !p.AllowInsecureHTTP {
			return nil, fmt.Errorf("%s %q must use https", field, raw)
		}
	default:
		return nil, fmt.Errorf("%s %q must use https", field, raw)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("%s %q is missing a host", field, raw)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("%s %q must not embed credentials", field, raw)
	}
	if parsed.Fragment != "" {
		return nil, fmt.Errorf("%s %q must not contain a fragment", field, raw)
	}
	return parsed, nil
}

// newOIDCHTTPClient builds an HTTP client that refuses blocked destinations at connect
// time and restricts redirects to the origin that was requested.
func newOIDCHTTPClient(policy OIDCEndpointPolicy) *http.Client {
	dialer := &net.Dialer{
		Timeout:   defaultOIDCHTTPClient,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			return checkOIDCDialAddress(address)
		},
	}
	return &http.Client{
		Timeout: defaultOIDCHTTPClient,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          8,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			return checkOIDCRedirect(policy, request, via)
		},
	}
}

// checkOIDCDialAddress runs once per connection attempt with the resolved address, so a
// hostname that resolves to a blocked destination is refused even if an earlier lookup
// during URL validation returned something else.
func checkOIDCDialAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("oidc: unresolvable destination %q", address)
	}
	unmapped := addr.Unmap()
	if !unmapped.IsValid() || unmapped.IsUnspecified() {
		return fmt.Errorf("oidc: refusing to connect to %q", address)
	}
	for _, prefix := range blockedOIDCPrefixes {
		if prefix.Contains(unmapped) {
			return fmt.Errorf("oidc: refusing to connect to blocked destination %q", unmapped)
		}
	}
	return nil
}

// checkOIDCRedirect keeps a redirect on the origin it started from, so a provider (or
// anyone able to answer for it) cannot steer discovery or key retrieval elsewhere, and
// cannot downgrade an https endpoint to plaintext.
func checkOIDCRedirect(policy OIDCEndpointPolicy, request *http.Request, via []*http.Request) error {
	if len(via) >= maxOIDCRedirects {
		return fmt.Errorf("oidc: stopped after %d redirects", maxOIDCRedirects)
	}
	origin := via[0].URL
	if request.URL.Scheme != origin.Scheme || !strings.EqualFold(request.URL.Host, origin.Host) {
		return fmt.Errorf(
			"oidc: refusing cross-origin redirect from %s://%s to %s://%s",
			origin.Scheme, origin.Host, request.URL.Scheme, request.URL.Host,
		)
	}
	if request.URL.Scheme != "https" && !policy.AllowInsecureHTTP {
		return fmt.Errorf("oidc: refusing redirect to non-https %q", request.URL.Redacted())
	}
	return nil
}

// ValidateEndpoints checks the issuer and optional JWKS URL of an identity's OIDC
// configuration against the verifier's endpoint policy, so a bad destination is refused
// when the identity is written rather than at first login.
func (v *OIDCVerifier) ValidateEndpoints(issuer, jwksURL string) error {
	if _, err := v.policy.ValidateEndpointURL("oidc.issuer", issuer); err != nil {
		return err
	}
	if strings.TrimSpace(jwksURL) == "" {
		return nil
	}
	_, err := v.policy.ValidateEndpointURL("oidc.jwks_url", jwksURL)
	return err
}

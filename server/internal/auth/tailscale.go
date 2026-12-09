// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/model"
)

const (
	defaultTailscaleSocketPath = "/var/run/tailscale/tailscaled.sock"
	defaultTailscaleTimeout    = 5 * time.Second
	maxTailscaleWhoIsBytes     = 256 << 10 // 256 KiB
)

// TailscalePeer describes a verified Tailscale peer authenticated on the Admin Listener.
type TailscalePeer struct {
	LoginName   string
	DisplayName string
	NodeName    string
	Tags        []string
	Source      string
}

// TailscaleWhoIsVerifier verifies incoming Admin Listener peers using either trusted
// Tailscale Serve proxy headers or the local tailscaled Unix socket WhoIs API.
type TailscaleWhoIsVerifier struct {
	config         config.TailscaleWhoIsConfig
	httpClient     *http.Client
	allowed        map[string]struct{}
	trustedProxies []netip.Prefix
	proxyParseErr  error
}

type tailscaleWhoIsResponse struct {
	Node struct {
		Name string   `json:"Name"`
		Tags []string `json:"Tags"`
	} `json:"Node"`
	UserProfile struct {
		LoginName   string `json:"LoginName"`
		DisplayName string `json:"DisplayName"`
	} `json:"UserProfile"`
}

// NewTailscaleWhoIsVerifier constructs a TailscaleWhoIsVerifier from server configuration.
func NewTailscaleWhoIsVerifier(tailscaleConfig config.TailscaleWhoIsConfig) *TailscaleWhoIsVerifier {
	socketPath := strings.TrimSpace(tailscaleConfig.SocketPath)
	if socketPath == "" {
		socketPath = defaultTailscaleSocketPath
	}

	dialer := &net.Dialer{Timeout: defaultTailscaleTimeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}

	return newTailscaleWhoIsVerifier(tailscaleConfig, &http.Client{
		Transport: transport,
		Timeout:   defaultTailscaleTimeout,
	})
}

func newTailscaleWhoIsVerifier(tailscaleConfig config.TailscaleWhoIsConfig, httpClient *http.Client) *TailscaleWhoIsVerifier {
	allowed := make(map[string]struct{}, len(tailscaleConfig.AllowedLogins))
	for _, entry := range tailscaleConfig.AllowedLogins {
		normalized := strings.ToLower(strings.TrimSpace(entry))
		if normalized != "" {
			allowed[normalized] = struct{}{}
		}
	}
	trustedProxies, proxyParseErr := parseTrustedProxyPrefixes(tailscaleConfig.TrustedProxyCIDRs)
	return &TailscaleWhoIsVerifier{
		config:         tailscaleConfig,
		httpClient:     httpClient,
		allowed:        allowed,
		trustedProxies: trustedProxies,
		proxyParseErr:  proxyParseErr,
	}
}

func parseTrustedProxyPrefixes(entries []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(trimmed); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()))
			continue
		}
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid tailscale trusted_proxy_cidrs entry %q", entry)
		}
		unmapped := addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(unmapped, unmapped.BitLen()))
	}
	return prefixes, nil
}

// peerIsTrustedProxy reports whether the direct TCP peer of request is one of the
// configured Tailscale Serve proxies. Only RemoteAddr is consulted: forwarding headers
// are attacker-controlled and cannot establish that the request traversed the proxy.
func (v *TailscaleWhoIsVerifier) peerIsTrustedProxy(remoteAddr string) bool {
	addr, ok := parsePeerAddr(remoteAddr)
	if !ok {
		return false
	}
	for _, prefix := range v.trustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func parsePeerAddr(remoteAddr string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = host
	}
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// Enabled reports whether Tailscale WhoIs verification is enabled.
func (v *TailscaleWhoIsVerifier) Enabled() bool {
	return v != nil && v.config.Enabled
}

// VerifyRequest authenticates an incoming HTTP request via trusted proxy headers or tailscaled localapi WhoIs.
func (v *TailscaleWhoIsVerifier) VerifyRequest(ctx context.Context, request *http.Request) (TailscalePeer, error) {
	if !v.Enabled() {
		return TailscalePeer{}, fmt.Errorf("%w: tailscale whois authentication is disabled", model.ErrUnauthorized)
	}
	if request == nil {
		return TailscalePeer{}, fmt.Errorf("%w: request is required", model.ErrUnauthorized)
	}
	if len(v.allowed) == 0 {
		return TailscalePeer{}, fmt.Errorf("%w: tailscale allowed_logins is empty", model.ErrForbidden)
	}

	if v.config.TrustProxyHeaders {
		if v.proxyParseErr != nil {
			return TailscalePeer{}, fmt.Errorf("%w: %v", model.ErrUnauthorized, v.proxyParseErr)
		}
		login := strings.TrimSpace(request.Header.Get("Tailscale-User-Login"))
		if login != "" {
			if !v.peerIsTrustedProxy(request.RemoteAddr) {
				return TailscalePeer{}, fmt.Errorf(
					"%w: tailscale identity headers rejected from untrusted peer %q",
					model.ErrUnauthorized,
					request.RemoteAddr,
				)
			}
			displayName := strings.TrimSpace(request.Header.Get("Tailscale-User-Name"))
			if !v.isAllowed(login, nil) {
				return TailscalePeer{}, fmt.Errorf("%w: tailscale login %q is not in allowed_logins", model.ErrForbidden, login)
			}
			return TailscalePeer{
				LoginName:   login,
				DisplayName: displayName,
				Source:      "proxy_header",
			}, nil
		}
	}

	remoteAddr := strings.TrimSpace(request.RemoteAddr)
	if remoteAddr == "" {
		return TailscalePeer{}, fmt.Errorf("%w: missing remote address for tailscale whois lookup", model.ErrUnauthorized)
	}
	return v.WhoIs(ctx, remoteAddr)
}

// WhoIs queries the local tailscaled socket for remoteAddr and checks AllowedLogins.
func (v *TailscaleWhoIsVerifier) WhoIs(ctx context.Context, remoteAddr string) (TailscalePeer, error) {
	if !v.Enabled() {
		return TailscalePeer{}, fmt.Errorf("%w: tailscale whois authentication is disabled", model.ErrUnauthorized)
	}
	if len(v.allowed) == 0 {
		return TailscalePeer{}, fmt.Errorf("%w: tailscale allowed_logins is empty", model.ErrForbidden)
	}

	endpoint := "http://local-tailscaled.sock/localapi/v0/whois?addr=" + url.QueryEscape(strings.TrimSpace(remoteAddr))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return TailscalePeer{}, fmt.Errorf("%w: build tailscale whois request: %v", model.ErrUnauthorized, err)
	}

	response, err := v.httpClient.Do(request)
	if err != nil {
		return TailscalePeer{}, fmt.Errorf("%w: tailscale whois lookup failed: %v", model.ErrUnauthorized, err)
	}
	defer func() {
		_ = response.Body.Close()
	}()

	if response.StatusCode != http.StatusOK {
		return TailscalePeer{}, fmt.Errorf("%w: tailscale whois returned status %d", model.ErrUnauthorized, response.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxTailscaleWhoIsBytes+1))
	if err != nil {
		return TailscalePeer{}, fmt.Errorf("%w: read tailscale whois response: %v", model.ErrUnauthorized, err)
	}
	if len(body) > maxTailscaleWhoIsBytes {
		return TailscalePeer{}, fmt.Errorf("%w: tailscale whois response exceeded limit", model.ErrUnauthorized)
	}

	var parsed tailscaleWhoIsResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return TailscalePeer{}, fmt.Errorf("%w: decode tailscale whois response: %v", model.ErrUnauthorized, err)
	}

	login := strings.TrimSpace(parsed.UserProfile.LoginName)
	displayName := strings.TrimSpace(parsed.UserProfile.DisplayName)
	nodeName := strings.TrimSpace(parsed.Node.Name)
	tags := append([]string(nil), parsed.Node.Tags...)

	if login == "" && len(tags) == 0 {
		return TailscalePeer{}, fmt.Errorf("%w: tailscale whois response contained no login or tags", model.ErrUnauthorized)
	}
	if !v.isAllowed(login, tags) {
		return TailscalePeer{}, fmt.Errorf("%w: tailscale peer %q is not in allowed_logins", model.ErrForbidden, login)
	}

	return TailscalePeer{
		LoginName:   login,
		DisplayName: displayName,
		NodeName:    nodeName,
		Tags:        tags,
		Source:      "localapi",
	}, nil
}

func (v *TailscaleWhoIsVerifier) isAllowed(login string, tags []string) bool {
	if login != "" {
		if _, ok := v.allowed[strings.ToLower(strings.TrimSpace(login))]; ok {
			return true
		}
	}
	for _, tag := range tags {
		if _, ok := v.allowed[strings.ToLower(strings.TrimSpace(tag))]; ok {
			return true
		}
	}
	return false
}

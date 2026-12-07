// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package broker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cafecito-games/boveda/internal/config"
	"github.com/cafecito-games/boveda/pkg/client"
)

const (
	defaultSinkMode           = 0o640
	defaultRenewRatio         = 0.7
	defaultRetryInterval      = 5 * time.Second
	defaultRequestTimeout     = 15 * time.Second
	defaultMinRefreshInterval = time.Second
)

// Option configures a Broker instance.
type Option func(*Broker)

// WithHTTPClient overrides the HTTP client used to communicate with the Boveda server.
func WithHTTPClient(httpClient *http.Client) Option {
	return func(broker *Broker) {
		if httpClient != nil {
			broker.httpClient = httpClient
		}
	}
}

// WithClock overrides the clock function used to evaluate token expiry and renewal timing.
func WithClock(clock func() time.Time) Option {
	return func(broker *Broker) {
		if clock != nil {
			broker.clock = clock
		}
	}
}

// WithMinRefreshInterval sets the minimum delay between consecutive renewal cycles.
func WithMinRefreshInterval(interval time.Duration) Option {
	return func(broker *Broker) {
		if interval > 0 {
			broker.minRefreshInterval = interval
		}
	}
}

// WithRemoveSinkOnExit configures whether the token sink file is removed on graceful shutdown.
func WithRemoveSinkOnExit(remove bool) Option {
	return func(broker *Broker) {
		broker.removeSinkOnExit = remove
	}
}

// Broker implements the local rotating token-broker daemon for `boveda agent`.
type Broker struct {
	config             config.AgentConfig
	logger             *slog.Logger
	client             *client.Client
	httpClient         *http.Client
	clock              func() time.Time
	minRefreshInterval time.Duration
	removeSinkOnExit   bool
}

// New validates agentConfig and constructs a ready-to-run Broker.
func New(agentConfig config.AgentConfig, logger *slog.Logger, options ...Option) (*Broker, error) {
	applyDefaults(&agentConfig)
	if err := agentConfig.ResolveCredentials(); err != nil {
		return nil, err
	}
	if err := agentConfig.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}

	broker := &Broker{
		config:             agentConfig,
		logger:             logger,
		clock:              time.Now,
		minRefreshInterval: defaultMinRefreshInterval,
	}
	for _, option := range options {
		if option != nil {
			option(broker)
		}
	}

	clientOptions := []client.Option{
		client.WithUniversalAuth(agentConfig.ClientID, agentConfig.ClientSecret),
		client.WithRequestTimeout(agentConfig.RequestTimeout),
		client.WithMaxAttempts(1),
	}
	if broker.httpClient != nil {
		clientOptions = append(clientOptions, client.WithHTTPClient(broker.httpClient))
	}

	apiClient, err := client.New(agentConfig.URL, clientOptions...)
	if err != nil {
		return nil, fmt.Errorf("create boveda client: %w", err)
	}
	broker.client = apiClient
	return broker, nil
}

// RunOnce authenticates with Universal Auth, writes the token atomically to SinkPath, and returns the token metadata.
func (b *Broker) RunOnce(ctx context.Context) (client.TokenResponse, error) {
	return b.loginAndWrite(ctx)
}

// Run continuously authenticates, writes the active bearer token atomically to SinkPath,
// renews before expiry, and falls back to fresh Universal Auth login as MaxExpiresAt approaches.
// It returns nil after graceful shutdown when ctx is canceled.
func (b *Broker) Run(ctx context.Context) error {
	defer b.cleanupOnExit()

	var current client.TokenResponse
	hasToken := false

	for {
		if ctx.Err() != nil {
			b.logger.Info("broker shutting down", "sink_path", b.config.SinkPath)
			return nil
		}

		if !hasToken {
			token, err := b.loginAndWrite(ctx)
			if err != nil {
				if ctx.Err() != nil {
					b.logger.Info("broker shutting down", "sink_path", b.config.SinkPath)
					return nil
				}
				b.logger.Warn("initial authentication failed; retrying",
					"error", err,
					"retry_in", b.config.RetryInterval.String(),
				)
				if !waitContext(ctx, b.config.RetryInterval) {
					b.logger.Info("broker shutting down", "sink_path", b.config.SinkPath)
					return nil
				}
				continue
			}
			current = token
			hasToken = true
		}

		delay := b.nextRefreshDelay(b.clock(), current)
		if !waitContext(ctx, delay) {
			b.logger.Info("broker shutting down", "sink_path", b.config.SinkPath)
			return nil
		}

		updated, err := b.refreshOrRelogin(ctx, current)
		if err != nil {
			if ctx.Err() != nil {
				b.logger.Info("broker shutting down", "sink_path", b.config.SinkPath)
				return nil
			}
			b.logger.Warn("token refresh failed; retrying",
				"error", err,
				"retry_in", b.config.RetryInterval.String(),
			)
			if !waitContext(ctx, b.config.RetryInterval) {
				b.logger.Info("broker shutting down", "sink_path", b.config.SinkPath)
				return nil
			}
			hasToken = false
			continue
		}
		current = updated
	}
}

func (b *Broker) refreshOrRelogin(ctx context.Context, current client.TokenResponse) (client.TokenResponse, error) {
	now := b.clock()
	if b.shouldRelogin(now, current) {
		b.logger.Info("token approaching max lifetime; performing fresh login",
			"identity_id", current.IdentityID,
			"max_expires_at", current.MaxExpiresAt.UTC().Format(time.RFC3339),
		)
		return b.loginAndWrite(ctx)
	}

	renewed, err := b.renewAndWrite(ctx, current)
	if err == nil {
		return renewed, nil
	}
	if ctx.Err() != nil {
		return client.TokenResponse{}, err
	}

	b.logger.Warn("token renewal failed; falling back to fresh login",
		"identity_id", current.IdentityID,
		"error", err,
	)
	return b.loginAndWrite(ctx)
}

func (b *Broker) loginAndWrite(ctx context.Context) (client.TokenResponse, error) {
	token, err := b.client.LoginUniversal(ctx, b.config.ClientID, b.config.ClientSecret)
	if err != nil {
		return client.TokenResponse{}, fmt.Errorf("universal auth login: %w", err)
	}
	if strings.TrimSpace(token.AccessToken) == "" {
		return client.TokenResponse{}, errors.New("universal auth login: empty access token in response")
	}

	b.client.SetToken(token.AccessToken)
	if err := b.writeSinkAtomic(token.AccessToken); err != nil {
		return client.TokenResponse{}, err
	}

	b.logger.Info("broker updated token via universal auth",
		"identity_id", token.IdentityID,
		"identity_name", token.IdentityName,
		"expires_at", token.ExpiresAt.UTC().Format(time.RFC3339),
		"max_expires_at", token.MaxExpiresAt.UTC().Format(time.RFC3339),
		"sink_path", b.config.SinkPath,
	)
	return token, nil
}

func (b *Broker) renewAndWrite(ctx context.Context, current client.TokenResponse) (client.TokenResponse, error) {
	renewed, err := b.client.RenewToken(ctx)
	if err != nil {
		return client.TokenResponse{}, fmt.Errorf("renew token: %w", err)
	}
	if strings.TrimSpace(renewed.AccessToken) == "" {
		return client.TokenResponse{}, errors.New("renew token: empty access token in response")
	}
	if !current.ExpiresAt.IsZero() && !renewed.ExpiresAt.After(current.ExpiresAt) {
		return client.TokenResponse{}, errors.New("renew token: expiry did not advance")
	}

	b.client.SetToken(renewed.AccessToken)
	if err := b.writeSinkAtomic(renewed.AccessToken); err != nil {
		return client.TokenResponse{}, err
	}

	b.logger.Info("broker renewed token",
		"identity_id", renewed.IdentityID,
		"identity_name", renewed.IdentityName,
		"expires_at", renewed.ExpiresAt.UTC().Format(time.RFC3339),
		"max_expires_at", renewed.MaxExpiresAt.UTC().Format(time.RFC3339),
		"sink_path", b.config.SinkPath,
	)
	return renewed, nil
}

func (b *Broker) shouldRelogin(now time.Time, token client.TokenResponse) bool {
	if token.MaxExpiresAt.IsZero() {
		return false
	}
	if !now.Before(token.MaxExpiresAt) {
		return true
	}
	if !token.ExpiresAt.IsZero() && !token.ExpiresAt.Before(token.MaxExpiresAt) {
		return true
	}
	return token.MaxExpiresAt.Sub(now) <= b.minRefreshInterval
}

func (b *Broker) nextRefreshDelay(now time.Time, token client.TokenResponse) time.Duration {
	remaining := token.ExpiresAt.Sub(now)
	if !token.MaxExpiresAt.IsZero() {
		remainingMax := token.MaxExpiresAt.Sub(now)
		if remainingMax < remaining {
			remaining = remainingMax
		}
	}
	if remaining <= 0 {
		return b.minRefreshInterval
	}

	delay := time.Duration(float64(remaining) * b.config.RenewRatio)
	if delay < b.minRefreshInterval {
		return b.minRefreshInterval
	}
	return delay
}

func (b *Broker) writeSinkAtomic(token string) error {
	sinkDirectory := filepath.Dir(b.config.SinkPath)
	if err := os.MkdirAll(sinkDirectory, 0o750); err != nil {
		return fmt.Errorf("create sink directory %q: %w", sinkDirectory, err)
	}

	tempFile, err := os.CreateTemp(sinkDirectory, ".boveda-token-*")
	if err != nil {
		return fmt.Errorf("create temp sink file in %q: %w", sinkDirectory, err)
	}
	tempPath := tempFile.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tempPath)
		}
	}()

	if _, err := tempFile.WriteString(token); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write temp sink file: %w", err)
	}
	if err := tempFile.Chmod(os.FileMode(b.config.SinkMode)); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("chmod temp sink file: %w", err)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync temp sink file: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temp sink file: %w", err)
	}
	if err := os.Rename(tempPath, b.config.SinkPath); err != nil {
		return fmt.Errorf("rename temp sink file to %q: %w", b.config.SinkPath, err)
	}
	renamed = true
	return nil
}

func (b *Broker) cleanupOnExit() {
	if !b.removeSinkOnExit {
		return
	}
	if err := os.Remove(b.config.SinkPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		b.logger.Warn("failed to remove sink file on exit",
			"sink_path", b.config.SinkPath,
			"error", err,
		)
	}
}

func applyDefaults(agentConfig *config.AgentConfig) {
	if agentConfig.SinkMode == 0 {
		agentConfig.SinkMode = defaultSinkMode
	}
	if agentConfig.RenewRatio <= 0 || agentConfig.RenewRatio >= 1 {
		agentConfig.RenewRatio = defaultRenewRatio
	}
	if agentConfig.RetryInterval <= 0 {
		agentConfig.RetryInterval = defaultRetryInterval
	}
	if agentConfig.RequestTimeout <= 0 {
		agentConfig.RequestTimeout = defaultRequestTimeout
	}
}

func waitContext(ctx context.Context, duration time.Duration) bool {
	if duration <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

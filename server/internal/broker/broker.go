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

	observe "github.com/cafecito-games/observe/sdk/go"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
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

// WithTelemetry attaches an Observe telemetry provider to the token broker.
func WithTelemetry(tel *telemetry.Telemetry) Option {
	return func(broker *Broker) {
		broker.telemetry = tel
	}
}

// WithSinkInspector overrides the function used to inspect the sink's backing filesystem.
func WithSinkInspector(inspector func(string) (SinkFilesystemInfo, error)) Option {
	return func(broker *Broker) {
		if inspector != nil {
			broker.sinkInspector = inspector
		}
	}
}

// Broker implements the local rotating token-broker daemon for `boveda agent`.
type Broker struct {
	config             config.AgentConfig
	logger             *slog.Logger
	telemetry          *telemetry.Telemetry
	client             *client.Client
	httpClient         *http.Client
	clock              func() time.Time
	sinkInspector      func(string) (SinkFilesystemInfo, error)
	minRefreshInterval time.Duration
	removeSinkOnExit   bool
	warnedSinkDirGroup bool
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
	httpClient := broker.httpClient
	if broker.telemetry.Enabled() {
		if httpClient == nil {
			httpClient = &http.Client{
				Timeout:   agentConfig.RequestTimeout,
				Transport: broker.telemetry.WrapHTTPTransport(http.DefaultTransport),
			}
		} else {
			cloned := *httpClient
			cloned.Transport = broker.telemetry.WrapHTTPTransport(cloned.Transport)
			httpClient = &cloned
		}
	}
	if httpClient != nil {
		clientOptions = append(clientOptions, client.WithHTTPClient(httpClient))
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

	b.LogSinkFilesystem(ctx)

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
		b.logger.InfoContext(ctx, "token approaching max lifetime; performing fresh login",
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

	b.logger.WarnContext(ctx, "token renewal failed; falling back to fresh login",
		"identity_id", current.IdentityID,
		"error", err,
	)
	return b.loginAndWrite(ctx)
}

func (b *Broker) loginAndWrite(ctx context.Context) (client.TokenResponse, error) {
	started := time.Now()
	spanCtx, span := b.telemetry.StartSpan(ctx, "broker.login", "agent.auth", nil)
	spanStatus := observe.SpanStatusInternalError
	defer func() {
		_ = span.End(spanStatus)
	}()

	token, err := b.client.LoginUniversal(spanCtx, b.config.ClientID, b.config.ClientSecret)
	elapsed := time.Since(started)
	if err != nil {
		b.recordAuthOperation(spanCtx, "login", "error", elapsed)
		b.telemetry.CaptureError(spanCtx, err, map[string]string{"component": "broker", "operation": "login"}, b.config.ClientID)
		return client.TokenResponse{}, fmt.Errorf("universal auth login: %w", err)
	}
	if strings.TrimSpace(token.AccessToken) == "" {
		emptyErr := errors.New("universal auth login: empty access token in response")
		b.recordAuthOperation(spanCtx, "login", "error", elapsed)
		b.telemetry.CaptureError(spanCtx, emptyErr, map[string]string{"component": "broker", "operation": "login"}, b.config.ClientID)
		return client.TokenResponse{}, emptyErr
	}

	b.client.SetToken(token.AccessToken)
	if err := b.writeSinkAtomic(spanCtx, token.AccessToken); err != nil {
		b.recordAuthOperation(spanCtx, "login", "error", elapsed)
		return client.TokenResponse{}, err
	}

	spanStatus = observe.SpanStatusOK
	b.recordAuthOperation(spanCtx, "login", "ok", elapsed)
	b.recordTokenTTL(spanCtx, token)
	b.logger.InfoContext(spanCtx, "broker updated token via universal auth",
		"identity_id", token.IdentityID,
		"identity_name", token.IdentityName,
		"expires_at", token.ExpiresAt.UTC().Format(time.RFC3339),
		"max_expires_at", token.MaxExpiresAt.UTC().Format(time.RFC3339),
		"sink_path", b.config.SinkPath,
	)
	return token, nil
}

func (b *Broker) renewAndWrite(ctx context.Context, current client.TokenResponse) (client.TokenResponse, error) {
	started := time.Now()
	spanCtx, span := b.telemetry.StartSpan(ctx, "broker.renew", "agent.auth", nil)
	spanStatus := observe.SpanStatusInternalError
	defer func() {
		_ = span.End(spanStatus)
	}()

	renewed, err := b.client.RenewToken(spanCtx)
	elapsed := time.Since(started)
	if err != nil {
		b.recordAuthOperation(spanCtx, "renew", "error", elapsed)
		b.telemetry.CaptureError(spanCtx, err, map[string]string{"component": "broker", "operation": "renew"}, b.config.ClientID)
		return client.TokenResponse{}, fmt.Errorf("renew token: %w", err)
	}
	if strings.TrimSpace(renewed.AccessToken) == "" {
		emptyErr := errors.New("renew token: empty access token in response")
		b.recordAuthOperation(spanCtx, "renew", "error", elapsed)
		b.telemetry.CaptureError(spanCtx, emptyErr, map[string]string{"component": "broker", "operation": "renew"}, b.config.ClientID)
		return client.TokenResponse{}, emptyErr
	}
	if !current.ExpiresAt.IsZero() && !renewed.ExpiresAt.After(current.ExpiresAt) {
		staleErr := errors.New("renew token: expiry did not advance")
		b.recordAuthOperation(spanCtx, "renew", "error", elapsed)
		b.telemetry.CaptureError(spanCtx, staleErr, map[string]string{"component": "broker", "operation": "renew"}, b.config.ClientID)
		return client.TokenResponse{}, staleErr
	}

	b.client.SetToken(renewed.AccessToken)
	if err := b.writeSinkAtomic(spanCtx, renewed.AccessToken); err != nil {
		b.recordAuthOperation(spanCtx, "renew", "error", elapsed)
		return client.TokenResponse{}, err
	}

	spanStatus = observe.SpanStatusOK
	b.recordAuthOperation(spanCtx, "renew", "ok", elapsed)
	b.recordTokenTTL(spanCtx, renewed)
	b.logger.InfoContext(spanCtx, "broker renewed token",
		"identity_id", renewed.IdentityID,
		"identity_name", renewed.IdentityName,
		"expires_at", renewed.ExpiresAt.UTC().Format(time.RFC3339),
		"max_expires_at", renewed.MaxExpiresAt.UTC().Format(time.RFC3339),
		"sink_path", b.config.SinkPath,
	)
	return renewed, nil
}

func (b *Broker) recordAuthOperation(ctx context.Context, operation, outcome string, elapsed time.Duration) {
	attrs := observe.Attributes{
		"operation": operation,
		"outcome":   outcome,
	}
	b.telemetry.RecordCounter(ctx, "boveda.agent.auth.operations", 1, attrs)
	b.telemetry.RecordDuration(ctx, "boveda.agent.auth.duration_ms", elapsed, attrs)
}

func (b *Broker) recordTokenTTL(ctx context.Context, token client.TokenResponse) {
	if token.ExpiresAt.IsZero() {
		return
	}
	remainingSeconds := max(token.ExpiresAt.Sub(b.clock()).Seconds(), 0)
	b.telemetry.RecordGauge(ctx, "boveda.agent.token.ttl_seconds", remainingSeconds, observe.UnitSecond, nil)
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

func (b *Broker) writeSinkAtomic(ctx context.Context, token string) error {
	err := b.writeSinkAtomicFile(token)
	if err != nil {
		b.telemetry.RecordCounter(ctx, "boveda.agent.sink.writes", 1, observe.Attributes{"outcome": "error"})
		b.telemetry.CaptureError(ctx, err, map[string]string{"component": "broker", "operation": "write_sink"}, b.config.ClientID)
		return err
	}
	b.telemetry.RecordCounter(ctx, "boveda.agent.sink.writes", 1, observe.Attributes{"outcome": "ok"})
	return nil
}

func (b *Broker) writeSinkAtomicFile(token string) error {
	sinkDirectory := filepath.Dir(b.config.SinkPath)
	createdDirs, err := prepareSinkDirectoryOS(sinkDirectory)
	if err != nil {
		return fmt.Errorf("create sink directory %q: %w", sinkDirectory, err)
	}
	dirGroupWarning, err := alignSinkDirectoryGroupOS(sinkDirectory, createdDirs)
	if err != nil {
		return err
	}
	if dirGroupWarning != "" && !b.warnedSinkDirGroup {
		b.warnedSinkDirGroup = true
		b.logger.Warn(dirGroupWarning,
			"sink_path", b.config.SinkPath,
			"sink_directory", sinkDirectory,
		)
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
	if err := alignTempSinkFileGroupOS(tempFile); err != nil {
		_ = tempFile.Close()
		return err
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

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
	"github.com/cafecito-games/boveda/server/internal/vault"
)

const (
	httpReadHeaderTimeout = 10 * time.Second
	httpReadTimeout       = 30 * time.Second
	httpWriteTimeout      = 60 * time.Second
	httpIdleTimeout       = 120 * time.Second
)

// Option customizes a Server instance.
type Option func(*Server)

// WithTelemetry attaches an Observe telemetry provider to the HTTP server.
func WithTelemetry(tel *telemetry.Telemetry) Option {
	return func(srv *Server) {
		srv.telemetry = tel
	}
}

// Server hosts Boveda's split Workload and Admin HTTP listeners.
type Server struct {
	vault           *vault.Vault
	config          config.Config
	logger          *slog.Logger
	telemetry       *telemetry.Telemetry
	trustedProxies  []netip.Prefix
	workloadLimiter *ipRateLimiter

	workloadInFlight atomic.Int64
	adminInFlight    atomic.Int64

	workloadHandler http.Handler
	adminHandler    http.Handler

	mu               sync.Mutex
	workloadServer   *http.Server
	adminServer      *http.Server
	workloadListener net.Listener
	adminListener    net.Listener
}

// New constructs a split-listener HTTP Server wired to vault and cfg.
func New(vaultEngine *vault.Vault, cfg config.Config, logger *slog.Logger, options ...Option) (*Server, error) {
	if vaultEngine == nil {
		return nil, errors.New("server: vault engine is required")
	}

	cfg.ApplyDefaults()
	if strings.TrimSpace(cfg.Server.WorkloadListen) == "" && strings.TrimSpace(cfg.Server.AdminListen) == "" {
		return nil, errors.New("server: at least one of workload_listen or admin_listen must be configured")
	}

	trustedProxies, err := parseTrustedProxies(cfg.Server.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}

	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	srv := &Server{
		vault:           vaultEngine,
		config:          cfg,
		logger:          logger,
		trustedProxies:  trustedProxies,
		workloadLimiter: newIPRateLimiter(cfg.Server.RateLimitPerMin, nil),
	}
	for _, option := range options {
		if option != nil {
			option(srv)
		}
	}

	workloadMux := http.NewServeMux()
	srv.registerWorkloadRoutes(workloadMux, model.ListenerWorkload)
	if cfg.Server.AllowAdminOnWorkload {
		srv.registerAdminRoutes(workloadMux, model.ListenerWorkload)
	}
	srv.workloadHandler = srv.wrapHandler(model.ListenerWorkload, workloadMux)

	adminMux := http.NewServeMux()
	srv.registerWorkloadRoutes(adminMux, model.ListenerAdmin)
	srv.registerAdminRoutes(adminMux, model.ListenerAdmin)
	srv.adminHandler = srv.wrapHandler(model.ListenerAdmin, adminMux)

	return srv, nil
}

// CollectMetrics emits periodic server and vault gauges into tel.
func (s *Server) CollectMetrics(ctx context.Context, tel *telemetry.Telemetry) {
	if !tel.Enabled() {
		return
	}
	tel.RecordGauge(ctx, "boveda.http.ratelimit.tracked_clients", float64(s.workloadLimiter.trackedClients()), "", nil)
	s.vault.CollectMetrics(ctx, tel)
}

// WorkloadHandler returns the HTTP handler for the Workload Listener (useful for httptest).
func (s *Server) WorkloadHandler() http.Handler {
	return s.workloadHandler
}

// AdminHandler returns the HTTP handler for the Admin Listener (useful for httptest).
func (s *Server) AdminHandler() http.Handler {
	return s.adminHandler
}

// WorkloadAddr returns the bound TCP address of the Workload Listener if started.
func (s *Server) WorkloadAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.workloadListener == nil {
		return ""
	}
	return s.workloadListener.Addr().String()
}

// AdminAddr returns the bound TCP address of the Admin Listener if started.
func (s *Server) AdminAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.adminListener == nil {
		return ""
	}
	return s.adminListener.Addr().String()
}

// Start binds configured listeners and serves until ctx is canceled or a listener fails.
func (s *Server) Start(ctx context.Context) error {
	var (
		workloadListener net.Listener
		adminListener    net.Listener
		err              error
	)

	if address := strings.TrimSpace(s.config.Server.WorkloadListen); address != "" {
		workloadListener, err = net.Listen("tcp", address)
		if err != nil {
			return fmt.Errorf("listen workload on %q: %w", address, err)
		}
	}
	if address := strings.TrimSpace(s.config.Server.AdminListen); address != "" {
		adminListener, err = net.Listen("tcp", address)
		if err != nil {
			if workloadListener != nil {
				_ = workloadListener.Close()
			}
			return fmt.Errorf("listen admin on %q: %w", address, err)
		}
	}

	s.mu.Lock()
	if workloadListener != nil {
		s.workloadListener = workloadListener
		s.workloadServer = newHTTPServer(s.workloadHandler)
	}
	if adminListener != nil {
		s.adminListener = adminListener
		s.adminServer = newHTTPServer(s.adminHandler)
	}
	workloadServer := s.workloadServer
	adminServer := s.adminServer
	s.mu.Unlock()

	errChannel := make(chan error, 2)
	var serveGroup sync.WaitGroup

	if workloadListener != nil && workloadServer != nil {
		s.logger.Info("workload listener started", slog.String("address", workloadListener.Addr().String()))
		serveGroup.Go(func() {
			if serveErr := workloadServer.Serve(workloadListener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errChannel <- fmt.Errorf("workload server: %w", serveErr)
			}
		})
	}

	if adminListener != nil && adminServer != nil {
		s.logger.Info("admin listener started", slog.String("address", adminListener.Addr().String()))
		serveGroup.Go(func() {
			if serveErr := adminServer.Serve(adminListener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errChannel <- fmt.Errorf("admin server: %w", serveErr)
			}
		})
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errChannel:
	}

	shutdownTimeout := s.config.Server.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = 15 * time.Second
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	shutdownErr := s.Shutdown(shutdownCtx)
	serveGroup.Wait()

	if runErr != nil {
		return errors.Join(runErr, shutdownErr)
	}
	return shutdownErr
}

// Shutdown gracefully stops all running HTTP listeners.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	workloadServer := s.workloadServer
	adminServer := s.adminServer
	s.workloadServer = nil
	s.adminServer = nil
	s.workloadListener = nil
	s.adminListener = nil
	s.mu.Unlock()

	var errs []error
	if workloadServer != nil {
		if err := workloadServer.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("shutdown workload server: %w", err))
		}
	}
	if adminServer != nil {
		if err := adminServer.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("shutdown admin server: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (s *Server) registerWorkloadRoutes(mux *http.ServeMux, listener model.ListenerKind) {
	mux.HandleFunc("GET /v1/healthz", s.handleHealthz(listener))
	mux.HandleFunc("GET /v1/readyz", s.handleReadyz(listener))

	mux.HandleFunc("POST /v1/auth/universal/login", s.handleUniversalLogin(listener))
	mux.HandleFunc("POST /v1/auth/oidc/login", s.handleOIDCLogin(listener))
	mux.HandleFunc("POST /v1/auth/token/renew", s.handleTokenRenew(listener))
	mux.HandleFunc("POST /v1/auth/token/revoke", s.handleTokenRevoke(listener))
	mux.HandleFunc("GET /v1/auth/whoami", s.handleWhoAmI(listener))

	mux.HandleFunc("GET /v1/projects/{project}/envs/{env}/folders", s.handleListFolders(listener))
	mux.HandleFunc("POST /v1/projects/{project}/envs/{env}/folders", s.handleCreateFolder(listener))
	mux.HandleFunc("DELETE /v1/projects/{project}/envs/{env}/folders", s.handleDeleteFolder(listener))

	mux.HandleFunc("GET /v1/projects/{project}/envs/{env}/secrets", s.handleListSecrets(listener))
	mux.HandleFunc("GET /v1/projects/{project}/envs/{env}/secrets/{name}", s.handleGetSecret(listener))
	mux.HandleFunc("PUT /v1/projects/{project}/envs/{env}/secrets/{name}", s.handlePutSecret(listener))
	mux.HandleFunc("DELETE /v1/projects/{project}/envs/{env}/secrets/{name}", s.handleDeleteSecret(listener))
	mux.HandleFunc("GET /v1/projects/{project}/envs/{env}/secrets/{name}/versions", s.handleListSecretVersions(listener))
	mux.HandleFunc("POST /v1/projects/{project}/envs/{env}/secrets/{name}/rollback", s.handleRollbackSecret(listener))
}

func (s *Server) registerAdminRoutes(mux *http.ServeMux, listener model.ListenerKind) {
	mux.HandleFunc("GET /v1/admin/status", s.handleAdminStatus(listener))

	mux.HandleFunc("GET /v1/admin/projects", s.handleListProjects(listener))
	mux.HandleFunc("POST /v1/admin/projects", s.handleCreateProject(listener))
	mux.HandleFunc("GET /v1/admin/projects/{project}", s.handleGetProject(listener))
	mux.HandleFunc("PATCH /v1/admin/projects/{project}", s.handleUpdateProject(listener))
	mux.HandleFunc("DELETE /v1/admin/projects/{project}", s.handleDeleteProject(listener))

	mux.HandleFunc("POST /v1/admin/projects/{project}/envs", s.handleCreateEnvironment(listener))
	mux.HandleFunc("DELETE /v1/admin/projects/{project}/envs/{env}", s.handleDeleteEnvironment(listener))

	mux.HandleFunc("GET /v1/admin/identities", s.handleListIdentities(listener))
	mux.HandleFunc("POST /v1/admin/identities", s.handleCreateIdentity(listener))
	mux.HandleFunc("GET /v1/admin/identities/{id}", s.handleGetIdentity(listener))
	mux.HandleFunc("PATCH /v1/admin/identities/{id}", s.handleUpdateIdentity(listener))
	mux.HandleFunc("DELETE /v1/admin/identities/{id}", s.handleDeleteIdentity(listener))

	mux.HandleFunc("POST /v1/admin/identities/{id}/secrets", s.handleCreateClientSecret(listener))
	mux.HandleFunc("DELETE /v1/admin/identities/{id}/secrets/{secret_id}", s.handleRevokeClientSecret(listener))
	mux.HandleFunc("POST /v1/admin/identities/{id}/revoke-tokens", s.handleRevokeIdentityTokens(listener))

	mux.HandleFunc("POST /v1/admin/policies/check", s.handleCheckPolicy(listener))
	mux.HandleFunc("POST /v1/admin/oidc/simulate", s.handleSimulateOIDC(listener))
	mux.HandleFunc("GET /v1/admin/audit", s.handleQueryAudit(listener))
	mux.HandleFunc("POST /v1/admin/rekey", s.handleRekey(listener))
	mux.HandleFunc("POST /v1/admin/backup", s.handleExportBackup(listener))
	mux.HandleFunc("POST /v1/admin/restore", s.handleRestoreBackup(listener))
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
}

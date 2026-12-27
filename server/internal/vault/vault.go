// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"

	"github.com/cafecito-games/boveda/server/internal/audit"
	"github.com/cafecito-games/boveda/server/internal/auth"
	"github.com/cafecito-games/boveda/server/internal/config"
	"github.com/cafecito-games/boveda/server/internal/crypto"
	"github.com/cafecito-games/boveda/server/internal/model"
	"github.com/cafecito-games/boveda/server/internal/policy"
	"github.com/cafecito-games/boveda/server/internal/storage"
	"github.com/cafecito-games/boveda/server/internal/telemetry"
)

const (
	revocationsAAD          = "revocations:v1"
	revocationPruneSkewSecs = 60
	jsonContentType         = "application/json"
)

// Caller describes the authenticated principal and request transport context for a vault operation.
type Caller struct {
	Identity   *model.Identity
	Claims     *model.TokenClaims
	AuthMethod string
	Listener   model.ListenerKind
	SourceIP   string
	RequestID  string
}

// Options configures opening a Vault instance.
type Options struct {
	Config            config.Config
	Store             storage.Store
	Version           string
	OIDCVerifier      *auth.OIDCVerifier
	TailscaleVerifier *auth.TailscaleWhoIsVerifier
	Logger            *slog.Logger
	Telemetry         *telemetry.Telemetry
	Now               func() time.Time
}

type revocationStoreData struct {
	Tokens map[string]int64 `json:"tokens"`
}

// Vault is the core in-memory indexed, write-through encrypted secret engine.
type Vault struct {
	config            config.Config
	store             storage.Store
	version           string
	oidcVerifier      *auth.OIDCVerifier
	tailscaleVerifier *auth.TailscaleWhoIsVerifier
	logger            *slog.Logger
	telemetry         *telemetry.Telemetry
	auditLogger       *audit.Logger
	auditCancel       context.CancelFunc
	now               func() time.Time
	startedAt         time.Time

	mu          sync.RWMutex
	activeKEK   []byte
	keyring     *crypto.Keyring
	tokenSigner *auth.TokenSigner
	instanceID  string
	planHMACKey []byte
	plans       map[string]*storedPlan
	projects    map[string]*model.Project
	secrets     map[string]map[string]map[string]*model.SecretRecord
	identities  map[string]*model.Identity
	revocations map[string]int64
	closed      bool
}

type auditBlobStoreAdapter struct {
	store storage.Store
}

func (adapter *auditBlobStoreAdapter) Get(ctx context.Context, key string) ([]byte, error) {
	data, err := adapter.store.Get(ctx, key)
	if errors.Is(err, storage.ErrObjectNotFound) {
		return nil, model.ErrNotFound
	}
	return data, err
}

func (adapter *auditBlobStoreAdapter) Put(ctx context.Context, key string, data []byte, contentType string) error {
	return adapter.store.Put(ctx, key, data, contentType)
}

func (adapter *auditBlobStoreAdapter) ListKeys(ctx context.Context, prefix string) ([]string, error) {
	objects, err := adapter.store.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(objects))
	for _, object := range objects {
		keys = append(keys, object.Key)
	}
	return keys, nil
}

// Open initializes or hydrates a Vault from object storage using the configured Master Key (KEK).
func Open(ctx context.Context, options Options) (*Vault, error) {
	cfg := options.Config
	cfg.ApplyDefaults()
	cfg.ResolveEnv()

	store := options.Store
	if store == nil {
		var err error
		store, err = storage.NewFromConfig(cfg.Storage)
		if err != nil {
			return nil, fmt.Errorf("initialize storage: %w", err)
		}
	}

	kek, err := cfg.ResolveKEK()
	if err != nil {
		return nil, fmt.Errorf("resolve master key: %w", err)
	}

	var keyring *crypto.Keyring
	keyringBlob, err := store.Get(ctx, model.KeyringObjectKey)
	if errors.Is(err, storage.ErrObjectNotFound) {
		keyring, err = crypto.NewKeyring(kek, cfg.Storage.KEKID)
		if err != nil {
			return nil, fmt.Errorf("initialize keyring: %w", err)
		}
		encodedKeyring, marshalErr := keyring.Marshal()
		if marshalErr != nil {
			return nil, fmt.Errorf("marshal initial keyring: %w", marshalErr)
		}
		if putErr := store.Put(ctx, model.KeyringObjectKey, encodedKeyring, jsonContentType); putErr != nil {
			return nil, fmt.Errorf("persist initial keyring: %w", putErr)
		}
	} else if err != nil {
		return nil, fmt.Errorf("load keyring: %w", err)
	} else {
		keyring, err = crypto.UnmarshalKeyring(kek, keyringBlob)
		if err != nil {
			return nil, fmt.Errorf("unmarshal keyring: %w", err)
		}
	}

	// Audit archives are encrypted under a dedicated DEK that DEK rotation leaves
	// alone, because archives are immutable and are never re-encrypted. Generate it on
	// first use and persist the keyring so the key survives a restart.
	// The creation day doubles as the cutover from which unsealed archives are refused.
	if _, created, auditKeyErr := keyring.EnsureAuditDEK(time.Now().UTC()); auditKeyErr != nil {
		return nil, fmt.Errorf("initialize audit archive key: %w", auditKeyErr)
	} else if created {
		encodedKeyring, marshalErr := keyring.Marshal()
		if marshalErr != nil {
			return nil, fmt.Errorf("marshal keyring with audit key: %w", marshalErr)
		}
		if putErr := store.Put(ctx, model.KeyringObjectKey, encodedKeyring, jsonContentType); putErr != nil {
			return nil, fmt.Errorf("persist audit archive key: %w", putErr)
		}
	}

	privateKey, publicKey, _ := keyring.SigningKeys()
	tokenSigner := auth.NewTokenSigner(privateKey, publicKey)

	oidcVerifier := options.OIDCVerifier
	if oidcVerifier == nil {
		oidcVerifier = auth.NewOIDCVerifier(nil, auth.OIDCEndpointPolicy{
			AllowInsecureHTTP: cfg.Auth.OIDC.AllowInsecureIssuers,
		})
	}

	tailscaleVerifier := options.TailscaleVerifier
	if tailscaleVerifier == nil {
		tailscaleVerifier = auth.NewTailscaleWhoIsVerifier(cfg.Auth.TailscaleWhoIs)
	}

	nowFunc := options.Now
	if nowFunc == nil {
		nowFunc = time.Now
	}

	auditLogger := audit.NewLogger(
		&auditBlobStoreAdapter{store: store},
		cfg.Audit.RingSize,
		cfg.Audit.FlushInterval,
		cfg.Audit.FlushBatchSize,
		audit.WithArchiveSealer(keyring),
	)
	auditCtx, auditCancel := context.WithCancel(context.Background())

	instanceID, err := generateHexID("inst_", instanceIDRandomBytes)
	if err != nil {
		auditCancel()
		return nil, fmt.Errorf("generate vault instance ID: %w", err)
	}
	planHMACKey := make([]byte, planHMACKeyBytes)
	if _, err := rand.Read(planHMACKey); err != nil {
		auditCancel()
		return nil, fmt.Errorf("generate plan HMAC key: %w", err)
	}

	vaultInstance := &Vault{
		config:            cfg,
		store:             store,
		version:           options.Version,
		oidcVerifier:      oidcVerifier,
		tailscaleVerifier: tailscaleVerifier,
		logger:            options.Logger,
		telemetry:         options.Telemetry,
		auditLogger:       auditLogger,
		auditCancel:       auditCancel,
		now:               nowFunc,
		startedAt:         nowFunc().UTC(),
		activeKEK:         bytes.Clone(kek),
		keyring:           keyring,
		tokenSigner:       tokenSigner,
		instanceID:        instanceID,
		planHMACKey:       planHMACKey,
		plans:             make(map[string]*storedPlan),
		projects:          make(map[string]*model.Project),
		secrets:           make(map[string]map[string]map[string]*model.SecretRecord),
		identities:        make(map[string]*model.Identity),
		revocations:       make(map[string]int64),
	}
	vaultInstance.attachAuditHooks()

	hydrateStart := time.Now()
	hydrateCtx, hydrateSpan := vaultInstance.telemetry.StartSpan(ctx, "vault.hydrate", "vault", observe.Attributes{
		"storage.driver": store.Driver(),
	})
	if err := vaultInstance.hydrateLocked(hydrateCtx); err != nil {
		_ = hydrateSpan.End(observe.SpanStatusInternalError)
		auditCancel()
		return nil, fmt.Errorf("hydrate vault: %w", err)
	}
	hydrateElapsed := time.Since(hydrateStart)
	hydrateDurationMs := float64(hydrateElapsed) / float64(time.Millisecond)
	_ = hydrateSpan.End(observe.SpanStatusOK)
	vaultInstance.telemetry.RecordDuration(ctx, "boveda.vault.hydration.duration_ms", hydrateElapsed, observe.Attributes{
		"driver": store.Driver(),
	})
	if vaultInstance.logger != nil {
		secretCount := 0
		for _, environmentMap := range vaultInstance.secrets {
			for _, secretMap := range environmentMap {
				secretCount += len(secretMap)
			}
		}
		vaultInstance.logger.InfoContext(ctx, "vault hydrated",
			slog.String("storage_driver", store.Driver()),
			slog.Int("projects", len(vaultInstance.projects)),
			slog.Int("secrets", secretCount),
			slog.Int("identities", len(vaultInstance.identities)),
			slog.Int("revoked_tokens", len(vaultInstance.revocations)),
			slog.Float64("duration_ms", hydrateDurationMs),
		)
	}

	auditLogger.Start(auditCtx)
	return vaultInstance, nil
}

// Close stops background audit flushing and flushes remaining audit events to durable storage.
func (v *Vault) Close(ctx context.Context) error {
	v.mu.Lock()
	if v.closed {
		v.mu.Unlock()
		return nil
	}
	v.closed = true
	v.mu.Unlock()

	if v.auditCancel != nil {
		v.auditCancel()
	}
	if v.auditLogger != nil {
		return v.auditLogger.Close(ctx)
	}
	return nil
}

// Version returns the configured server version string.
func (v *Vault) Version() string {
	return v.version
}

// Ping checks liveness of the underlying storage backend.
func (v *Vault) Ping(ctx context.Context) error {
	return v.store.Ping(ctx)
}

// Status reports vault encryption state, storage metadata, counts, and audit statistics.
func (v *Vault) Status(ctx context.Context, caller *Caller) (model.VaultStatusResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.VaultStatusResponse{}, err
	}
	if err := v.authorizeAdmin(ctx, caller, "admin.status", "*", "*", "/"); err != nil {
		return model.VaultStatusResponse{}, err
	}

	v.mu.RLock()
	projectCount := len(v.projects)
	environmentCount := 0
	for _, project := range v.projects {
		environmentCount += len(project.Environments)
	}
	secretCount := 0
	for _, environmentMap := range v.secrets {
		for _, secretMap := range environmentMap {
			secretCount += len(secretMap)
		}
	}
	identityCount := len(v.identities)
	activeKEKID := v.keyring.ActiveKEKID()
	v.mu.RUnlock()

	buffered, lastFlush := v.auditLogger.Stats()
	uptimeSeconds := max(int64(v.currentTime().Sub(v.startedAt).Seconds()), 0)

	return model.VaultStatusResponse{
		Version:          v.version,
		Capabilities:     model.ServerCapabilities(),
		StorageDriver:    v.store.Driver(),
		StorageBucket:    v.store.Bucket(),
		StoragePrefix:    v.store.Prefix(),
		ActiveKEKID:      activeKEKID,
		PublicURL:        v.config.Server.PublicURL,
		ProjectCount:     projectCount,
		EnvironmentCount: environmentCount,
		SecretCount:      secretCount,
		IdentityCount:    identityCount,
		AuditBuffered:    buffered,
		LastAuditFlushAt: lastFlush,
		UptimeSeconds:    uptimeSeconds,
	}, nil
}

// QueryAudit returns filtered audit log events from memory and archived S3 batches. The
// archive scan is bounded per request, so the result reports whether older archives were
// left unread and where the caller may resume.
func (v *Vault) QueryAudit(ctx context.Context, caller *Caller, filter model.AuditFilter) (model.AuditQueryResult, error) {
	if err := v.authorizeAdmin(ctx, caller, "admin.audit.query", filter.Project, "*", "/"); err != nil {
		return model.AuditQueryResult{}, err
	}
	result, err := v.auditLogger.QueryPage(ctx, filter)
	if err != nil {
		return model.AuditQueryResult{}, err
	}
	if result.Events == nil {
		result.Events = []model.AuditEvent{}
	}
	return result, nil
}

// AuthenticateBearer validates either the configured bootstrap admin token or a signed Boveda bearer token.
func (v *Vault) AuthenticateBearer(ctx context.Context, rawToken string, listener model.ListenerKind, sourceIP string) (*Caller, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	spanCtx, span := v.telemetry.StartSpan(ctx, "auth.authenticate_bearer", "auth", observe.Attributes{
		"listener": string(listener),
	})
	defer func() { _ = span.End(observe.SpanStatusOK) }()

	token := strings.TrimSpace(rawToken)
	if token == "" {
		v.recordAuthMetric(spanCtx, "bearer", listener, "denied", 0)
		return nil, fmt.Errorf("%w: missing bearer token", model.ErrUnauthorized)
	}

	bootstrapToken := strings.TrimSpace(v.config.Auth.BootstrapAdminToken)
	if bootstrapToken != "" && constantTimeTokenEqual(token, bootstrapToken) {
		if listener != model.ListenerAdmin && !v.config.Server.AllowAdminOnWorkload {
			v.recordAuthMetric(spanCtx, "bootstrap_token", listener, "denied", 0)
			return nil, fmt.Errorf("%w: bootstrap admin token is restricted to the admin listener", model.ErrForbidden)
		}
		networkScope := model.NetworkScopePrivateOnly
		if v.config.Server.AllowAdminOnWorkload {
			networkScope = model.NetworkScopeAny
		}
		identity := &model.Identity{
			ID:           "bootstrap-admin",
			Name:         "bootstrap-admin",
			AuthType:     model.AuthTypeAdmin,
			IsAdmin:      true,
			NetworkScope: networkScope,
			Policies:     []model.PolicyRule{},
		}
		v.recordAuthMetric(spanCtx, "bootstrap_token", listener, "allowed", 0)
		return &Caller{
			Identity:   identity,
			AuthMethod: "bootstrap_token",
			Listener:   listener,
			SourceIP:   sourceIP,
		}, nil
	}

	v.mu.RLock()
	signer := v.tokenSigner
	v.mu.RUnlock()

	claims, err := signer.Verify(token)
	if err != nil {
		v.recordAuthMetric(spanCtx, "bearer", listener, "denied", 0)
		return nil, err
	}

	v.mu.RLock()
	_, isRevoked := v.revocations[claims.JTI]
	storedIdentity, exists := v.identities[claims.Subject]
	var identityCopy *model.Identity
	if exists {
		cloned := cloneIdentity(storedIdentity)
		identityCopy = &cloned
	}
	v.mu.RUnlock()

	if isRevoked {
		v.recordAuthMetric(spanCtx, claims.AuthMethod, listener, "denied", 0)
		return nil, fmt.Errorf("%w: token has been revoked", model.ErrUnauthorized)
	}
	if !exists || identityCopy == nil {
		v.recordAuthMetric(spanCtx, claims.AuthMethod, listener, "denied", 0)
		return nil, fmt.Errorf("%w: token identity no longer exists", model.ErrUnauthorized)
	}
	if identityCopy.Disabled {
		v.recordAuthMetric(spanCtx, claims.AuthMethod, listener, "denied", 0)
		return nil, fmt.Errorf("%w: identity is disabled", model.ErrUnauthorized)
	}
	if identityCopy.AgentAccess != "" {
		if err := validateRestrictedIdentityCandidate(identityCopy); err != nil {
			v.recordAuthMetric(spanCtx, claims.AuthMethod, listener, "denied", 0)
			return nil, fmt.Errorf("%w: identity has malformed agent_access restriction", model.ErrUnauthorized)
		}
	}
	if claims.TokenGeneration != identityCopy.TokenGeneration || claims.AgentAccess != identityCopy.AgentAccess {
		v.recordAuthMetric(spanCtx, claims.AuthMethod, listener, "denied", 0)
		return nil, fmt.Errorf("%w: token was invalidated by identity revocation or restriction change", model.ErrUnauthorized)
	}
	if identityCopy.TokenGeneration == 0 && identityCopy.RevokedBefore != nil && claims.IssuedAt <= identityCopy.RevokedBefore.Unix() {
		v.recordAuthMetric(spanCtx, claims.AuthMethod, listener, "denied", 0)
		return nil, fmt.Errorf("%w: token was issued before identity revocation", model.ErrUnauthorized)
	}
	if err := checkIdentityNetworkAccess(identityCopy, listener, sourceIP); err != nil {
		v.recordAuthMetric(spanCtx, claims.AuthMethod, listener, "denied", 0)
		return nil, err
	}

	v.recordAuthMetric(spanCtx, claims.AuthMethod, listener, "allowed", 0)
	claimsCopy := claims
	return &Caller{
		Identity:   identityCopy,
		Claims:     &claimsCopy,
		AuthMethod: claims.AuthMethod,
		Listener:   listener,
		SourceIP:   sourceIP,
	}, nil
}

// AuthenticateTailscale verifies a Tailscale peer on the Admin Listener when Tailscale WhoIs is enabled.
func (v *Vault) AuthenticateTailscale(ctx context.Context, request *http.Request, listener model.ListenerKind, sourceIP string) (*Caller, error) {
	spanCtx, span := v.telemetry.StartSpan(ctx, "auth.authenticate_tailscale", "auth", observe.Attributes{
		"listener": string(listener),
	})
	defer func() { _ = span.End(observe.SpanStatusOK) }()

	if listener != model.ListenerAdmin {
		v.recordAuthMetric(spanCtx, "tailscale_whois", listener, "denied", 0)
		return nil, fmt.Errorf("%w: tailscale authentication is restricted to the admin listener", model.ErrUnauthorized)
	}
	if !v.tailscaleVerifier.Enabled() {
		return nil, fmt.Errorf("%w: tailscale authentication is disabled", model.ErrUnauthorized)
	}

	peer, err := v.tailscaleVerifier.VerifyRequest(spanCtx, request)
	if err != nil {
		v.recordAuthMetric(spanCtx, "tailscale_whois", listener, "denied", 0)
		return nil, err
	}

	actorSuffix := peer.LoginName
	if actorSuffix == "" && len(peer.Tags) > 0 {
		actorSuffix = peer.Tags[0]
	}
	if actorSuffix == "" {
		actorSuffix = "unknown"
	}
	actorID := "tailscale:" + actorSuffix
	actorName := peer.DisplayName
	if actorName == "" {
		actorName = peer.LoginName
	}
	if actorName == "" {
		actorName = actorID
	}

	identity := &model.Identity{
		ID:           actorID,
		Name:         actorName,
		AuthType:     model.AuthTypeAdmin,
		IsAdmin:      true,
		NetworkScope: model.NetworkScopePrivateOnly,
		Policies:     []model.PolicyRule{},
	}

	v.recordAuthMetric(spanCtx, "tailscale_whois", listener, "allowed", 0)
	return &Caller{
		Identity:   identity,
		AuthMethod: "tailscale_whois",
		Listener:   listener,
		SourceIP:   sourceIP,
	}, nil
}

// LoginUniversal verifies Universal Auth client credentials and issues a short-lived signed bearer token.
func (v *Vault) LoginUniversal(
	ctx context.Context,
	request model.LoginUniversalRequest,
	listener model.ListenerKind,
	sourceIP string,
	requestID string,
) (model.TokenResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.TokenResponse{}, err
	}

	started := time.Now()
	spanCtx, span := v.telemetry.StartSpan(ctx, "auth.login_universal", "auth", observe.Attributes{
		"listener": string(listener),
	})
	defer func() { _ = span.End(observe.SpanStatusOK) }()

	clientID := strings.TrimSpace(request.ClientID)
	if clientID == "" || request.ClientSecret == "" {
		v.recordAuthMetric(spanCtx, "universal", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, clientID, "", "universal", listener, sourceIP, "auth.universal.login", "unauthorized", "missing client_id or client_secret")
		return model.TokenResponse{}, fmt.Errorf("%w: invalid client credentials", model.ErrUnauthorized)
	}

	v.mu.RLock()
	storedIdentity, exists := v.identities[clientID]
	var identityCopy *model.Identity
	if exists {
		cloned := cloneIdentity(storedIdentity)
		identityCopy = &cloned
	}
	signer := v.tokenSigner
	v.mu.RUnlock()

	if !exists || identityCopy == nil || (identityCopy.AuthType != model.AuthTypeUniversal && identityCopy.AuthType != model.AuthTypeAdmin) {
		v.recordAuthMetric(spanCtx, "universal", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, clientID, "", "universal", listener, sourceIP, "auth.universal.login", "unauthorized", "unknown or incompatible universal identity")
		return model.TokenResponse{}, fmt.Errorf("%w: invalid client credentials", model.ErrUnauthorized)
	}

	now := v.currentTime().UTC()
	secretMatched := false
	for _, secretRecord := range identityCopy.ClientSecrets {
		if secretRecord.RevokedAt != nil {
			continue
		}
		if secretRecord.ExpiresAt != nil && !now.Before(*secretRecord.ExpiresAt) {
			continue
		}
		matched, verifyErr := crypto.VerifySecretContext(spanCtx, request.ClientSecret, secretRecord.Hash)
		if verifyErr == nil && matched {
			secretMatched = true
			break
		}
	}

	if !secretMatched {
		v.recordAuthMetric(spanCtx, "universal", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, identityCopy.ID, identityCopy.Name, "universal", listener, sourceIP, "auth.universal.login", "unauthorized", "client secret mismatch or expired/revoked")
		return model.TokenResponse{}, fmt.Errorf("%w: invalid client credentials", model.ErrUnauthorized)
	}

	if identityCopy.Disabled {
		v.recordAuthMetric(spanCtx, "universal", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, identityCopy.ID, identityCopy.Name, "universal", listener, sourceIP, "auth.universal.login", "unauthorized", "identity is disabled")
		return model.TokenResponse{}, fmt.Errorf("%w: identity is disabled", model.ErrUnauthorized)
	}
	if identityCopy.AgentAccess != "" {
		if err := validateRestrictedIdentityCandidate(identityCopy); err != nil {
			v.recordAuthMetric(spanCtx, "universal", listener, "denied", time.Since(started))
			v.recordAuthFailure(spanCtx, requestID, identityCopy.ID, identityCopy.Name, "universal", listener, sourceIP, "auth.universal.login", "unauthorized", "identity has malformed agent_access restriction")
			return model.TokenResponse{}, fmt.Errorf("%w: identity has malformed agent_access restriction", model.ErrUnauthorized)
		}
	}

	if err := checkIdentityNetworkAccess(identityCopy, listener, sourceIP); err != nil {
		v.recordAuthMetric(spanCtx, "universal", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, identityCopy.ID, identityCopy.Name, "universal", listener, sourceIP, "auth.universal.login", "forbidden", err.Error())
		return model.TokenResponse{}, err
	}

	token, claims, err := signer.IssueForIdentity(identityCopy, "universal", listener, v.config.Auth.DefaultTokenTTL, v.config.Auth.DefaultMaxTTL)
	if err != nil {
		v.recordAuthMetric(spanCtx, "universal", listener, "error", time.Since(started))
		return model.TokenResponse{}, err
	}

	v.recordAuthMetric(spanCtx, "universal", listener, "allowed", time.Since(started))
	v.telemetry.RecordCounter(spanCtx, "boveda.auth.tokens.issued", 1, observe.Attributes{
		"method":   "universal",
		"listener": string(listener),
	})
	v.recordAuditEvent(spanCtx, model.AuditEvent{
		Timestamp:  v.currentTime().UTC(),
		RequestID:  requestID,
		ActorID:    identityCopy.ID,
		ActorName:  identityCopy.Name,
		AuthMethod: "universal",
		Listener:   listener,
		SourceIP:   sourceIP,
		Action:     "auth.universal.login",
		Outcome:    "allowed",
	})

	return tokenResponseFromClaims(token, claims), nil
}

// LoginOIDC verifies an OIDC JWT against the identity's trust configuration and issues a short-lived signed token.
func (v *Vault) LoginOIDC(
	ctx context.Context,
	request model.LoginOIDCRequest,
	listener model.ListenerKind,
	sourceIP string,
	requestID string,
) (model.TokenResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.TokenResponse{}, err
	}

	started := time.Now()
	spanCtx, span := v.telemetry.StartSpan(ctx, "auth.login_oidc", "auth", observe.Attributes{
		"listener": string(listener),
	})
	defer func() { _ = span.End(observe.SpanStatusOK) }()

	identityID := strings.TrimSpace(request.IdentityID)
	rawJWT := strings.TrimSpace(request.JWT)
	if identityID == "" || rawJWT == "" {
		v.recordAuthMetric(spanCtx, "oidc", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, identityID, "", "oidc", listener, sourceIP, "auth.oidc.login", "unauthorized", "missing identity_id or jwt")
		return model.TokenResponse{}, fmt.Errorf("%w: oidc authentication failed", model.ErrUnauthorized)
	}

	v.mu.RLock()
	storedIdentity, exists := v.identities[identityID]
	var identityCopy *model.Identity
	if exists {
		cloned := cloneIdentity(storedIdentity)
		identityCopy = &cloned
	}
	signer := v.tokenSigner
	v.mu.RUnlock()

	if !exists || identityCopy == nil {
		v.recordAuthMetric(spanCtx, "oidc", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, identityID, "", "oidc", listener, sourceIP, "auth.oidc.login", "unauthorized", fmt.Sprintf("oidc identity %q not found", identityID))
		return model.TokenResponse{}, fmt.Errorf("%w: oidc authentication failed", model.ErrUnauthorized)
	}
	if identityCopy.AuthType != model.AuthTypeOIDC || identityCopy.OIDC == nil {
		v.recordAuthMetric(spanCtx, "oidc", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, identityCopy.ID, identityCopy.Name, "oidc", listener, sourceIP, "auth.oidc.login", "unauthorized", "identity is not configured for oidc authentication")
		return model.TokenResponse{}, fmt.Errorf("%w: oidc authentication failed", model.ErrUnauthorized)
	}
	if identityCopy.Disabled {
		v.recordAuthMetric(spanCtx, "oidc", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, identityCopy.ID, identityCopy.Name, "oidc", listener, sourceIP, "auth.oidc.login", "unauthorized", "identity is disabled")
		return model.TokenResponse{}, fmt.Errorf("%w: oidc authentication failed", model.ErrUnauthorized)
	}
	if identityCopy.AgentAccess != "" {
		if err := validateRestrictedIdentityCandidate(identityCopy); err != nil {
			v.recordAuthMetric(spanCtx, "oidc", listener, "denied", time.Since(started))
			v.recordAuthFailure(spanCtx, requestID, identityCopy.ID, identityCopy.Name, "oidc", listener, sourceIP, "auth.oidc.login", "unauthorized", "identity has malformed agent_access restriction")
			return model.TokenResponse{}, fmt.Errorf("%w: oidc authentication failed", model.ErrUnauthorized)
		}
	}
	if err := checkIdentityNetworkAccess(identityCopy, listener, sourceIP); err != nil {
		v.recordAuthMetric(spanCtx, "oidc", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, identityCopy.ID, identityCopy.Name, "oidc", listener, sourceIP, "auth.oidc.login", "forbidden", err.Error())
		return model.TokenResponse{}, err
	}

	verifyCtx, verifySpan := v.telemetry.StartSpan(spanCtx, "auth.oidc.verify_jwt", "auth.oidc", observe.Attributes{
		"oidc.issuer": identityCopy.OIDC.Issuer,
	})
	_, _, failureDetail, err := v.oidcVerifier.VerifyJWT(verifyCtx, *identityCopy.OIDC, rawJWT)
	if err != nil {
		_ = verifySpan.End(observe.SpanStatusInvalidArgument)
		detail := failureDetail
		if detail == "" {
			detail = err.Error()
		}
		v.recordAuthMetric(spanCtx, "oidc", listener, "denied", time.Since(started))
		v.recordAuthFailure(spanCtx, requestID, identityCopy.ID, identityCopy.Name, "oidc", listener, sourceIP, "auth.oidc.login", "unauthorized", detail)
		return model.TokenResponse{}, fmt.Errorf("%w: oidc authentication failed", model.ErrUnauthorized)
	}
	_ = verifySpan.End(observe.SpanStatusOK)

	token, claims, err := signer.IssueForIdentity(identityCopy, "oidc", listener, v.config.Auth.DefaultTokenTTL, v.config.Auth.DefaultMaxTTL)
	if err != nil {
		v.recordAuthMetric(spanCtx, "oidc", listener, "error", time.Since(started))
		return model.TokenResponse{}, err
	}

	v.recordAuthMetric(spanCtx, "oidc", listener, "allowed", time.Since(started))
	v.telemetry.RecordCounter(spanCtx, "boveda.auth.tokens.issued", 1, observe.Attributes{
		"method":   "oidc",
		"listener": string(listener),
	})
	v.recordAuditEvent(spanCtx, model.AuditEvent{
		Timestamp:  v.currentTime().UTC(),
		RequestID:  requestID,
		ActorID:    identityCopy.ID,
		ActorName:  identityCopy.Name,
		AuthMethod: "oidc",
		Listener:   listener,
		SourceIP:   sourceIP,
		Action:     "auth.oidc.login",
		Outcome:    "allowed",
	})

	return tokenResponseFromClaims(token, claims), nil
}

// RenewToken refreshes an active session token up to its original max_exp deadline.
func (v *Vault) RenewToken(ctx context.Context, caller *Caller) (model.TokenResponse, error) {
	if err := ctx.Err(); err != nil {
		return model.TokenResponse{}, err
	}
	if caller == nil || caller.Identity == nil {
		return model.TokenResponse{}, fmt.Errorf("%w: authentication required", model.ErrUnauthorized)
	}
	if caller.Claims == nil {
		return model.TokenResponse{}, fmt.Errorf("%w: current authentication method does not support token renewal", model.ErrInvalidInput)
	}

	v.mu.RLock()
	_, isRevoked := v.revocations[caller.Claims.JTI]
	storedIdentity, exists := v.identities[caller.Claims.Subject]
	var identityCopy *model.Identity
	if exists {
		cloned := cloneIdentity(storedIdentity)
		identityCopy = &cloned
	}
	signer := v.tokenSigner
	v.mu.RUnlock()

	if isRevoked || !exists || identityCopy == nil || identityCopy.Disabled {
		v.telemetry.RecordCounter(ctx, "boveda.auth.tokens.renewed", 1, observe.Attributes{
			"method":   caller.AuthMethod,
			"listener": string(caller.Listener),
			"outcome":  "denied",
		})
		return model.TokenResponse{}, fmt.Errorf("%w: token cannot be renewed", model.ErrUnauthorized)
	}
	if identityCopy.AgentAccess != "" {
		if err := validateRestrictedIdentityCandidate(identityCopy); err != nil {
			v.telemetry.RecordCounter(ctx, "boveda.auth.tokens.renewed", 1, observe.Attributes{
				"method":   caller.AuthMethod,
				"listener": string(caller.Listener),
				"outcome":  "denied",
			})
			return model.TokenResponse{}, fmt.Errorf("%w: identity has malformed agent_access restriction", model.ErrUnauthorized)
		}
	}
	if caller.Claims.TokenGeneration != identityCopy.TokenGeneration || caller.Claims.AgentAccess != identityCopy.AgentAccess {
		v.telemetry.RecordCounter(ctx, "boveda.auth.tokens.renewed", 1, observe.Attributes{
			"method":   caller.AuthMethod,
			"listener": string(caller.Listener),
			"outcome":  "denied",
		})
		return model.TokenResponse{}, fmt.Errorf("%w: token has been invalidated by identity restriction change", model.ErrUnauthorized)
	}
	if identityCopy.TokenGeneration == 0 && identityCopy.RevokedBefore != nil && caller.Claims.IssuedAt <= identityCopy.RevokedBefore.Unix() {
		v.telemetry.RecordCounter(ctx, "boveda.auth.tokens.renewed", 1, observe.Attributes{
			"method":   caller.AuthMethod,
			"listener": string(caller.Listener),
			"outcome":  "denied",
		})
		return model.TokenResponse{}, fmt.Errorf("%w: token has been revoked", model.ErrUnauthorized)
	}
	if err := checkIdentityNetworkAccess(identityCopy, caller.Listener, caller.SourceIP); err != nil {
		v.telemetry.RecordCounter(ctx, "boveda.auth.tokens.renewed", 1, observe.Attributes{
			"method":   caller.AuthMethod,
			"listener": string(caller.Listener),
			"outcome":  "denied",
		})
		return model.TokenResponse{}, err
	}

	token, claims, err := signer.Renew(*caller.Claims, identityCopy, v.config.Auth.DefaultTokenTTL)
	if err != nil {
		v.telemetry.RecordCounter(ctx, "boveda.auth.tokens.renewed", 1, observe.Attributes{
			"method":   caller.AuthMethod,
			"listener": string(caller.Listener),
			"outcome":  "denied",
		})
		return model.TokenResponse{}, err
	}

	v.telemetry.RecordCounter(ctx, "boveda.auth.tokens.renewed", 1, observe.Attributes{
		"method":   caller.AuthMethod,
		"listener": string(caller.Listener),
		"outcome":  "allowed",
	})
	v.recordCallerAudit(ctx, caller, "auth.token.renew", "", "", "", "", "allowed", "", "")
	return tokenResponseFromClaims(token, claims), nil
}

// RevokeCurrentToken revokes the caller's active signed token by persisting its JTI to storage.
func (v *Vault) RevokeCurrentToken(ctx context.Context, caller *Caller) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if caller == nil || caller.Identity == nil {
		return fmt.Errorf("%w: authentication required", model.ErrUnauthorized)
	}
	if caller.Claims == nil || caller.Claims.JTI == "" {
		return fmt.Errorf("%w: current authentication method does not have a revocable token", model.ErrInvalidInput)
	}

	nowUnix := v.currentTime().UTC().Unix()
	expiry := max(caller.Claims.ExpiresAt, caller.Claims.MaxExpiresAt)

	v.mu.Lock()
	updated := make(map[string]int64, len(v.revocations)+1)
	for tokenID, expiresAt := range v.revocations {
		if expiresAt >= nowUnix-revocationPruneSkewSecs {
			updated[tokenID] = expiresAt
		}
	}
	updated[caller.Claims.JTI] = expiry

	if err := v.persistRevocationsLocked(ctx, updated); err != nil {
		v.mu.Unlock()
		return fmt.Errorf("persist token revocation: %w", err)
	}
	v.revocations = updated
	v.mu.Unlock()

	v.telemetry.RecordCounter(ctx, "boveda.auth.tokens.revoked", 1, observe.Attributes{
		"scope": "token",
	})
	v.recordCallerAudit(ctx, caller, "auth.token.revoke", "", "", "", "", "allowed", "", "")
	return nil
}

// WhoAmI returns the authenticated caller's metadata, expiration, and effective policies.
func (v *Vault) WhoAmI(caller *Caller) model.WhoAmIResponse {
	if caller == nil || caller.Identity == nil {
		return model.WhoAmIResponse{
			Policies: []model.PolicyRule{},
		}
	}
	policies := make([]model.PolicyRule, len(caller.Identity.Policies))
	for index, rule := range caller.Identity.Policies {
		policies[index] = clonePolicyRule(rule)
	}
	networkScope := caller.Identity.NetworkScope
	if networkScope == "" {
		networkScope = model.NetworkScopePrivateOnly
	}
	var expiresAt *time.Time
	if caller.Claims != nil && caller.Claims.ExpiresAt > 0 {
		timestamp := time.Unix(caller.Claims.ExpiresAt, 0).UTC()
		expiresAt = &timestamp
	}
	return model.WhoAmIResponse{
		IdentityID:   caller.Identity.ID,
		IdentityName: caller.Identity.Name,
		AuthType:     caller.Identity.AuthType,
		AuthMethod:   caller.AuthMethod,
		IsAdmin:      caller.Identity.IsAdmin,
		AgentAccess:  caller.Identity.AgentAccess,
		NetworkScope: networkScope,
		Listener:     caller.Listener,
		ExpiresAt:    expiresAt,
		Policies:     policies,
	}
}

func (v *Vault) hydrateLocked(ctx context.Context) error {
	objects, err := v.store.List(ctx, "vault/")
	if err != nil {
		return fmt.Errorf("list vault objects: %w", err)
	}

	projects := make(map[string]*model.Project)
	secrets := make(map[string]map[string]map[string]*model.SecretRecord)
	identities := make(map[string]*model.Identity)
	revocations := make(map[string]int64)

	var secretObjectKeys []string

	for _, object := range objects {
		key := object.Key
		switch {
		case key == model.KeyringObjectKey:
			continue

		case key == model.RevocationsObjectKey:
			blob, getErr := v.store.Get(ctx, key)
			if getErr != nil {
				return fmt.Errorf("read revocations %q: %w", key, getErr)
			}
			plaintext, openErr := v.keyring.OpenVaultObject(revocationsAAD, blob)
			if openErr != nil {
				return fmt.Errorf("decrypt revocations %q: %w", key, openErr)
			}
			var payload revocationStoreData
			if unmarshalErr := json.Unmarshal(plaintext, &payload); unmarshalErr != nil {
				return fmt.Errorf("decode revocations %q: %w", key, unmarshalErr)
			}
			nowUnix := v.currentTime().UTC().Unix()
			for tokenID, expiresAt := range payload.Tokens {
				if expiresAt >= nowUnix-revocationPruneSkewSecs {
					revocations[tokenID] = expiresAt
				}
			}

		case strings.HasPrefix(key, "vault/identities/") && strings.HasSuffix(key, ".enc"):
			identityID := strings.TrimSuffix(strings.TrimPrefix(key, "vault/identities/"), ".enc")
			if identityID == "" || strings.Contains(identityID, "/") {
				continue
			}
			blob, getErr := v.store.Get(ctx, key)
			if getErr != nil {
				return fmt.Errorf("read identity %q: %w", key, getErr)
			}
			plaintext, openErr := v.keyring.OpenVaultObject(identityObjectAAD(identityID), blob)
			if openErr != nil {
				return fmt.Errorf("decrypt identity %q: %w", key, openErr)
			}
			var identity model.Identity
			if unmarshalErr := json.Unmarshal(plaintext, &identity); unmarshalErr != nil {
				return fmt.Errorf("decode identity %q: %w", key, unmarshalErr)
			}
			if identity.ID != identityID {
				return fmt.Errorf("identity %q ID mismatch: payload has %q", key, identity.ID)
			}
			if identity.Policies == nil {
				identity.Policies = []model.PolicyRule{}
			}
			if identity.AgentAccess != "" {
				if err := validateRestrictedIdentityCandidate(&identity); err != nil {
					return fmt.Errorf("identity %q has invalid persisted restriction: %w", key, err)
				}
			}
			identities[identity.ID] = &identity

		case strings.HasPrefix(key, "vault/projects/") && strings.HasSuffix(key, "/meta.enc"):
			trimmed := strings.TrimSuffix(strings.TrimPrefix(key, "vault/projects/"), "/meta.enc")
			if trimmed == "" || strings.Contains(trimmed, "/") {
				continue
			}
			projectSlug := trimmed
			blob, getErr := v.store.Get(ctx, key)
			if getErr != nil {
				return fmt.Errorf("read project metadata %q: %w", key, getErr)
			}
			plaintext, openErr := v.keyring.OpenProjectObject(projectSlug, projectMetaAAD(projectSlug), blob)
			if openErr != nil {
				return fmt.Errorf("decrypt project metadata %q: %w", key, openErr)
			}
			var project model.Project
			if unmarshalErr := json.Unmarshal(plaintext, &project); unmarshalErr != nil {
				return fmt.Errorf("decode project metadata %q: %w", key, unmarshalErr)
			}
			if project.Slug != projectSlug {
				return fmt.Errorf("project %q slug mismatch: payload has %q", key, project.Slug)
			}
			normalizeProjectStructure(&project)
			projects[project.Slug] = &project
			secrets[project.Slug] = make(map[string]map[string]*model.SecretRecord)
			for environmentSlug := range project.Environments {
				secrets[project.Slug][environmentSlug] = make(map[string]*model.SecretRecord)
			}

		case isSecretObjectKey(key):
			secretObjectKeys = append(secretObjectKeys, key)
		}
	}

	for _, key := range secretObjectKeys {
		projectSlug, environmentSlug, ok := parseSecretObjectKey(key)
		if !ok {
			continue
		}
		blob, getErr := v.store.Get(ctx, key)
		if getErr != nil {
			return fmt.Errorf("read secret %q: %w", key, getErr)
		}
		plaintext, openErr := v.keyring.OpenProjectObject(projectSlug, secretObjectAAD(key), blob)
		if openErr != nil {
			return fmt.Errorf("decrypt secret %q: %w", key, openErr)
		}
		var record model.SecretRecord
		if unmarshalErr := json.Unmarshal(plaintext, &record); unmarshalErr != nil {
			return fmt.Errorf("decode secret %q: %w", key, unmarshalErr)
		}
		if record.Project != projectSlug || record.Environment != environmentSlug {
			return fmt.Errorf("secret %q coordinate mismatch: payload has %s/%s", key, record.Project, record.Environment)
		}
		expectedKey := model.SecretObjectKey(record.Project, record.Environment, record.Path, record.Name)
		if expectedKey != key {
			return fmt.Errorf("secret %q path/name hash mismatch", key)
		}

		if secrets[projectSlug] == nil {
			secrets[projectSlug] = make(map[string]map[string]*model.SecretRecord)
		}
		if secrets[projectSlug][environmentSlug] == nil {
			secrets[projectSlug][environmentSlug] = make(map[string]*model.SecretRecord)
		}
		secrets[projectSlug][environmentSlug][secretMapKey(record.Path, record.Name)] = &record
	}

	v.projects = projects
	v.secrets = secrets
	v.identities = identities
	v.revocations = revocations
	return nil
}

func (v *Vault) authorizeAdmin(ctx context.Context, caller *Caller, auditAction, project, environment, path string) error {
	if caller == nil || caller.Identity == nil {
		return fmt.Errorf("%w: authentication required", model.ErrUnauthorized)
	}
	if caller.Listener != model.ListenerAdmin && !v.config.Server.AllowAdminOnWorkload {
		reason := "admin actions are restricted to the admin listener"
		v.telemetry.RecordCounter(ctx, "boveda.policy.evaluations", 1, observe.Attributes{
			"action":   string(model.ActionAdmin),
			"listener": string(caller.Listener),
			"outcome":  "denied",
		})
		v.recordCallerAudit(ctx, caller, auditAction, project, environment, path, "", "denied", "forbidden", reason)
		return fmt.Errorf("%w: %s", model.ErrForbidden, reason)
	}
	return v.authorizeOperation(ctx, caller, model.OperationAdmin, auditAction, project, environment, path, "")
}

func (v *Vault) authorizeOperation(ctx context.Context, caller *Caller, operation model.Operation, auditAction, project, environment, path, secretName string) error {
	if caller == nil || caller.Identity == nil {
		return fmt.Errorf("%w: authentication required", model.ErrUnauthorized)
	}
	spec, ok := model.LookupOperation(operation)
	if !ok {
		reason := fmt.Sprintf("unknown operation %q", operation)
		v.telemetry.RecordCounter(ctx, "boveda.policy.evaluations", 1, observe.Attributes{
			"action":   "unknown",
			"listener": string(caller.Listener),
			"outcome":  "denied",
		})
		v.recordCallerAudit(ctx, caller, auditAction, project, environment, path, secretName, "denied", "forbidden", reason)
		return fmt.Errorf("%w: %s", model.ErrForbidden, reason)
	}
	decision := policy.Evaluate(policy.Request{
		Identity:    caller.Identity,
		Action:      spec.PolicyAction,
		Operation:   spec.Operation,
		Project:     project,
		Environment: environment,
		Path:        path,
		Listener:    caller.Listener,
		SourceIP:    caller.SourceIP,
	})
	outcome := "allowed"
	if !decision.Allowed {
		outcome = "denied"
	}
	v.telemetry.RecordCounter(ctx, "boveda.policy.evaluations", 1, observe.Attributes{
		"action":   string(spec.PolicyAction),
		"listener": string(caller.Listener),
		"outcome":  outcome,
	})
	if !decision.Allowed {
		v.recordCallerAudit(ctx, caller, auditAction, project, environment, path, secretName, "denied", "forbidden", decision.Reason)
		return fmt.Errorf("%w: %s", model.ErrForbidden, decision.Reason)
	}
	return nil
}

func (v *Vault) persistKeyringLocked(ctx context.Context) error {
	encoded, err := v.keyring.Marshal()
	if err != nil {
		return fmt.Errorf("marshal keyring: %w", err)
	}
	if err := v.store.Put(ctx, model.KeyringObjectKey, encoded, jsonContentType); err != nil {
		return fmt.Errorf("store keyring: %w", err)
	}
	return nil
}

func (v *Vault) persistProjectLocked(ctx context.Context, project *model.Project) error {
	payload, err := json.Marshal(project)
	if err != nil {
		return fmt.Errorf("marshal project %q: %w", project.Slug, err)
	}
	blob, err := v.keyring.SealProjectObject(project.Slug, projectMetaAAD(project.Slug), payload)
	if err != nil {
		return fmt.Errorf("encrypt project %q: %w", project.Slug, err)
	}
	if err := v.store.Put(ctx, model.ProjectMetaObjectKey(project.Slug), blob, jsonContentType); err != nil {
		return fmt.Errorf("store project %q: %w", project.Slug, err)
	}
	return nil
}

func (v *Vault) persistSecretLocked(ctx context.Context, record *model.SecretRecord) error {
	objectKey := model.SecretObjectKey(record.Project, record.Environment, record.Path, record.Name)
	payload, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal secret %q: %w", record.Name, err)
	}
	blob, err := v.keyring.SealProjectObject(record.Project, secretObjectAAD(objectKey), payload)
	if err != nil {
		return fmt.Errorf("encrypt secret %q: %w", record.Name, err)
	}
	if err := v.store.Put(ctx, objectKey, blob, jsonContentType); err != nil {
		return fmt.Errorf("store secret %q: %w", record.Name, err)
	}
	return nil
}

func (v *Vault) persistIdentityLocked(ctx context.Context, identity *model.Identity) error {
	payload, err := json.Marshal(identity)
	if err != nil {
		return fmt.Errorf("marshal identity %q: %w", identity.ID, err)
	}
	blob, err := v.keyring.SealVaultObject(identityObjectAAD(identity.ID), payload)
	if err != nil {
		return fmt.Errorf("encrypt identity %q: %w", identity.ID, err)
	}
	if err := v.store.Put(ctx, model.IdentityObjectKey(identity.ID), blob, jsonContentType); err != nil {
		return fmt.Errorf("store identity %q: %w", identity.ID, err)
	}
	return nil
}

func (v *Vault) persistRevocationsLocked(ctx context.Context, revocations map[string]int64) error {
	payload, err := json.Marshal(revocationStoreData{Tokens: revocations})
	if err != nil {
		return fmt.Errorf("marshal revocations: %w", err)
	}
	blob, err := v.keyring.SealVaultObject(revocationsAAD, payload)
	if err != nil {
		return fmt.Errorf("encrypt revocations: %w", err)
	}
	if err := v.store.Put(ctx, model.RevocationsObjectKey, blob, jsonContentType); err != nil {
		return fmt.Errorf("store revocations: %w", err)
	}
	return nil
}

func (v *Vault) recordCallerAudit(ctx context.Context, caller *Caller, action, project, environment, path, secretName, outcome, errorCode, detail string) {
	event := model.AuditEvent{
		Timestamp:   v.currentTime().UTC(),
		Action:      action,
		Project:     project,
		Environment: environment,
		Path:        path,
		SecretName:  secretName,
		Outcome:     outcome,
		ErrorCode:   errorCode,
		Detail:      detail,
	}
	if caller != nil {
		event.RequestID = caller.RequestID
		event.AuthMethod = caller.AuthMethod
		event.Listener = caller.Listener
		event.SourceIP = caller.SourceIP
		if caller.Identity != nil {
			event.ActorID = caller.Identity.ID
			event.ActorName = caller.Identity.Name
		}
	}
	v.recordAuditEvent(ctx, event)
}

func (v *Vault) recordAuthFailure(ctx context.Context, requestID, actorID, actorName, authMethod string, listener model.ListenerKind, sourceIP, action, errorCode, detail string) {
	v.recordAuditEvent(ctx, model.AuditEvent{
		Timestamp:  v.currentTime().UTC(),
		RequestID:  requestID,
		ActorID:    actorID,
		ActorName:  actorName,
		AuthMethod: authMethod,
		Listener:   listener,
		SourceIP:   sourceIP,
		Action:     action,
		Outcome:    "denied",
		ErrorCode:  errorCode,
		Detail:     detail,
	})
}

func (v *Vault) currentTime() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now()
}

func (c *Caller) actorID() string {
	if c == nil || c.Identity == nil {
		return ""
	}
	return c.Identity.ID
}

func tokenResponseFromClaims(accessToken string, claims model.TokenClaims) model.TokenResponse {
	return model.TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresAt:    time.Unix(claims.ExpiresAt, 0).UTC(),
		MaxExpiresAt: time.Unix(claims.MaxExpiresAt, 0).UTC(),
		IdentityID:   claims.Subject,
		IdentityName: claims.IdentityName,
	}
}

func constantTimeTokenEqual(left, right string) bool {
	leftSum := sha256.Sum256([]byte(left))
	rightSum := sha256.Sum256([]byte(right))
	return subtle.ConstantTimeCompare(leftSum[:], rightSum[:]) == 1 && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func checkIdentityNetworkAccess(identity *model.Identity, listener model.ListenerKind, sourceIP string) error {
	networkScope := identity.NetworkScope
	if networkScope == "" {
		networkScope = model.NetworkScopePrivateOnly
	}
	if networkScope == model.NetworkScopePrivateOnly && listener == model.ListenerWorkload {
		return fmt.Errorf("%w: identity is restricted to private listener (network_scope=private_only)", model.ErrForbidden)
	}
	if identity.AgentAccess != "" && listener == model.ListenerWorkload {
		if model.AgentAccessAllowsWrite(identity.AgentAccess) {
			return fmt.Errorf("%w: restricted agent identity with agent_access=%s requires private listener (network_scope=private_only)", model.ErrForbidden, identity.AgentAccess)
		}
		if identity.AuthType == model.AuthTypeUniversal {
			return fmt.Errorf("%w: restricted universal agent identity requires private listener (network_scope=private_only)", model.ErrForbidden)
		}
	}
	if len(identity.AllowedCIDRs) == 0 {
		return nil
	}

	parsedAddr, err := parseSourceIPAddr(sourceIP)
	if err != nil {
		return fmt.Errorf("%w: %s", model.ErrForbidden, err.Error())
	}
	unmapped := parsedAddr.Unmap()
	for _, entry := range identity.AllowedCIDRs {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if prefix, prefixErr := netip.ParsePrefix(trimmed); prefixErr == nil {
			if prefix.Contains(parsedAddr) || prefix.Contains(unmapped) {
				return nil
			}
			continue
		}
		if allowedAddr, addrErr := netip.ParseAddr(trimmed); addrErr == nil {
			if allowedAddr.Unmap() == unmapped {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: source IP %s is not in allowed_cidrs", model.ErrForbidden, unmapped.String())
}

func parseSourceIPAddr(rawSourceIP string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(rawSourceIP)
	if trimmed == "" {
		return netip.Addr{}, errors.New("source IP is required by allowed_cidrs policy")
	}
	if addrPort, err := netip.ParseAddrPort(trimmed); err == nil {
		return addrPort.Addr(), nil
	}
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("source IP %q is invalid", rawSourceIP)
	}
	return addr, nil
}

func projectMetaAAD(projectSlug string) string {
	return "project-meta:v1:" + projectSlug
}

func secretObjectAAD(objectKey string) string {
	return "secret:v1:" + objectKey
}

func identityObjectAAD(identityID string) string {
	return "identity:v1:" + identityID
}

func secretMapKey(folderPath, secretName string) string {
	return folderPath + "\x00" + secretName
}

func isSecretObjectKey(objectKey string) bool {
	_, _, ok := parseSecretObjectKey(objectKey)
	return ok
}

func parseSecretObjectKey(objectKey string) (string, string, bool) {
	trimmed, ok := strings.CutPrefix(objectKey, "vault/projects/")
	if !ok || !strings.HasSuffix(trimmed, ".enc") {
		return "", "", false
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) != 5 || parts[1] != "envs" || parts[3] != "secrets" {
		return "", "", false
	}
	if parts[0] == "" || parts[2] == "" || parts[4] == ".enc" {
		return "", "", false
	}
	return parts[0], parts[2], true
}

func normalizeProjectStructure(project *model.Project) {
	if project.Environments == nil {
		project.Environments = make(map[string]*model.Environment)
	}
	for slug, environment := range project.Environments {
		if environment == nil {
			environment = &model.Environment{Slug: slug}
			project.Environments[slug] = environment
		}
		if environment.Slug == "" {
			environment.Slug = slug
		}
		environment.Folders = ensureRootAndSortFolders(environment.Folders)
	}
}

func ensureRootAndSortFolders(folders []string) []string {
	seen := make(map[string]struct{}, len(folders)+1)
	seen["/"] = struct{}{}
	for _, folder := range folders {
		normalized, err := model.NormalizeFolderPath(folder)
		if err != nil {
			continue
		}
		for _, ancestor := range model.AncestorFolders(normalized) {
			seen[ancestor] = struct{}{}
		}
	}
	sorted := make([]string, 0, len(seen))
	for folder := range seen {
		sorted = append(sorted, folder)
	}
	slices.Sort(sorted)
	return sorted
}

func clonePolicyRule(rule model.PolicyRule) model.PolicyRule {
	return model.PolicyRule{
		Effect:       rule.Effect,
		Projects:     append([]string(nil), rule.Projects...),
		Environments: append([]string(nil), rule.Environments...),
		Paths:        append([]string(nil), rule.Paths...),
		Actions:      append([]model.Action(nil), rule.Actions...),
	}
}

func cloneIdentity(identity *model.Identity) model.Identity {
	copied := *identity
	if len(identity.AllowedCIDRs) > 0 {
		copied.AllowedCIDRs = append([]string(nil), identity.AllowedCIDRs...)
	}
	copied.Policies = make([]model.PolicyRule, len(identity.Policies))
	for index, rule := range identity.Policies {
		copied.Policies[index] = clonePolicyRule(rule)
	}
	if len(identity.ClientSecrets) > 0 {
		copied.ClientSecrets = make([]model.ClientSecretRecord, len(identity.ClientSecrets))
		for index, secretRecord := range identity.ClientSecrets {
			recordCopy := secretRecord
			if secretRecord.ExpiresAt != nil {
				expiresCopy := *secretRecord.ExpiresAt
				recordCopy.ExpiresAt = &expiresCopy
			}
			if secretRecord.RevokedAt != nil {
				revokedCopy := *secretRecord.RevokedAt
				recordCopy.RevokedAt = &revokedCopy
			}
			copied.ClientSecrets[index] = recordCopy
		}
	}
	if identity.OIDC != nil {
		oidcCopy := *identity.OIDC
		if len(identity.OIDC.Claims) > 0 {
			oidcCopy.Claims = make(map[string][]string, len(identity.OIDC.Claims))
			for claimKey, values := range identity.OIDC.Claims {
				oidcCopy.Claims[claimKey] = append([]string(nil), values...)
			}
		}
		copied.OIDC = &oidcCopy
	}
	if identity.RevokedBefore != nil {
		revokedCopy := *identity.RevokedBefore
		copied.RevokedBefore = &revokedCopy
	}
	return copied
}

func generateHexID(prefix string, randomBytes int) (string, error) {
	buffer := make([]byte, randomBytes)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("generate random identifier: %w", err)
	}
	return prefix + hex.EncodeToString(buffer), nil
}

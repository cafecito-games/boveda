// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	observe "github.com/cafecito-games/observe/sdk/go"
	"gopkg.in/yaml.v3"
)

const (
	defaultWorkloadListen      = "127.0.0.1:8443"
	defaultAdminListen         = "127.0.0.1:8444"
	defaultRateLimitPerMin     = 120
	defaultAuthRateLimitPerMin = 10
	// defaultAdminRateLimitPerMin is higher than the workload budget because a single
	// operator client drives batch work over the admin listener: an import, an export,
	// or a folder walk issues many requests in quick succession from one address. The
	// expensive endpoints on this listener are the authentication routes, and those
	// have their own, much tighter budget.
	defaultAdminRateLimitPerMin = 600
	defaultMaxBodyBytes         = 4 << 20  // 4 MiB
	defaultMaxObjectBytes       = 64 << 20 // 64 MiB
	defaultVersionLimit         = 25
	defaultShutdownTimeout      = 15 * time.Second
	defaultTokenTTL             = 15 * time.Minute
	defaultMaxTTL               = 2 * time.Hour
	defaultAuditRingSize        = 2000
	defaultAuditFlushEvery      = 30 * time.Second
	defaultAuditFlushBatch      = 500
	defaultAgentRenewRatio      = 0.7
	defaultAgentRetryEvery      = 5 * time.Second
	defaultAgentReqTimeout      = 15 * time.Second
	defaultAgentSinkMode        = 0o640
	defaultTailscaleSocket      = "/var/run/tailscale/tailscaled.sock"
	defaultObserveMetricsInt    = 30 * time.Second
	requiredMasterKeyByteLen    = 32
)

// Config is the root server configuration loaded from boveda.yaml.
type Config struct {
	Server    ServerConfig  `yaml:"server"`
	Storage   StorageConfig `yaml:"storage"`
	Auth      AuthConfig    `yaml:"auth"`
	Audit     AuditConfig   `yaml:"audit"`
	Observe   ObserveConfig `yaml:"observe"`
	LogLevel  string        `yaml:"log_level"`
	LogFormat string        `yaml:"log_format"`
}

// ServerConfig controls HTTP listeners, rate limiting, and proxy trust.
type ServerConfig struct {
	WorkloadListen       string        `yaml:"workload_listen"`
	AdminListen          string        `yaml:"admin_listen"`
	PublicURL            string        `yaml:"public_url"`
	TrustedProxies       []string      `yaml:"trusted_proxies"`
	AllowAdminOnWorkload bool          `yaml:"allow_admin_on_workload"`
	RateLimitPerMin      int           `yaml:"rate_limit_per_min"`
	AuthRateLimitPerMin  int           `yaml:"auth_rate_limit_per_min"`
	AdminRateLimitPerMin int           `yaml:"admin_rate_limit_per_min"`
	MaxBodyBytes         int64         `yaml:"max_body_bytes"`
	DefaultVersionLimit  int           `yaml:"default_version_limit"`
	ShutdownTimeout      time.Duration `yaml:"shutdown_timeout"`
}

// StorageConfig configures the durable backing store and Master Key (KEK) source.
type StorageConfig struct {
	Driver           string `yaml:"driver"` // "s3", "file", "memory"
	Endpoint         string `yaml:"endpoint"`
	Region           string `yaml:"region"`
	Bucket           string `yaml:"bucket"`
	Prefix           string `yaml:"prefix"`
	AccessKey        string `yaml:"access_key"`
	AccessKeyEnv     string `yaml:"access_key_env"`
	SecretKey        string `yaml:"secret_key"`
	SecretKeyEnv     string `yaml:"secret_key_env"`
	VirtualHostStyle bool   `yaml:"virtual_host_style"`
	FileDir          string `yaml:"file_dir"`
	MaxObjectBytes   int64  `yaml:"max_object_bytes"`

	KEKFile string `yaml:"kek_file"`
	KEKEnv  string `yaml:"kek_env"`
	KEK     string `yaml:"kek"`
	KEKID   string `yaml:"kek_id"`
}

// TailscaleWhoIsConfig enables optional Tailscale peer identity verification on the Admin Listener.
type TailscaleWhoIsConfig struct {
	Enabled           bool     `yaml:"enabled"`
	SocketPath        string   `yaml:"socket_path"`
	TrustProxyHeaders bool     `yaml:"trust_proxy_headers"`
	TrustedProxyCIDRs []string `yaml:"trusted_proxy_cidrs"`
	AllowedLogins     []string `yaml:"allowed_logins"`
}

// OIDCDiscoveryConfig configures how OIDC issuer discovery and JWKS retrieval are constrained.
type OIDCDiscoveryConfig struct {
	// AllowInsecureIssuers permits plaintext http:// issuer and JWKS URLs. Intended for
	// local development against a test provider; leave false in production.
	AllowInsecureIssuers bool `yaml:"allow_insecure_issuers"`
}

// AuthConfig configures token lifetimes, bootstrap admin credentials, OIDC discovery
// constraints, and optional Tailscale WhoIs.
type AuthConfig struct {
	BootstrapAdminToken    string               `yaml:"bootstrap_admin_token"`
	BootstrapAdminTokenEnv string               `yaml:"bootstrap_admin_token_env"`
	DefaultTokenTTL        time.Duration        `yaml:"default_token_ttl"`
	DefaultMaxTTL          time.Duration        `yaml:"default_max_ttl"`
	OIDC                   OIDCDiscoveryConfig  `yaml:"oidc"`
	TailscaleWhoIs         TailscaleWhoIsConfig `yaml:"tailscale_whois"`
}

// AuditConfig configures in-memory audit buffering and S3 batch flushing.
type AuditConfig struct {
	RingSize       int           `yaml:"ring_size"`
	FlushInterval  time.Duration `yaml:"flush_interval"`
	FlushBatchSize int           `yaml:"flush_batch_size"`
}

// ObserveConfig configures structured logging, metrics, error capture, and tracing export to Observe.
type ObserveConfig struct {
	Enabled         bool          `yaml:"enabled"`
	Endpoint        string        `yaml:"endpoint"`
	ProjectID       string        `yaml:"project_id"`
	ProjectKey      string        `yaml:"project_key"`
	ProjectKeyEnv   string        `yaml:"project_key_env"`
	Service         string        `yaml:"service"`
	ServerID        string        `yaml:"server_id"`
	Environment     string        `yaml:"environment"`
	Release         string        `yaml:"release"`
	LogLevel        string        `yaml:"log_level"`
	AddSource       bool          `yaml:"add_source"`
	MetricsInterval time.Duration `yaml:"metrics_interval"`
	QueueSize       int           `yaml:"queue_size"`
	BatchSize       int           `yaml:"batch_size"`
	FlushInterval   time.Duration `yaml:"flush_interval"`
	RequestTimeout  time.Duration `yaml:"request_timeout"`
	MaxAttempts     int           `yaml:"max_attempts"`
}

// AgentConfig configures the local rotating token-broker daemon (`boveda agent`).
type AgentConfig struct {
	URL              string        `yaml:"url"`
	ClientID         string        `yaml:"client_id"`
	ClientIDFile     string        `yaml:"client_id_file"`
	ClientSecret     string        `yaml:"client_secret"`
	ClientSecretFile string        `yaml:"client_secret_file"`
	SinkPath         string        `yaml:"sink_path"`
	SinkMode         uint32        `yaml:"sink_mode"`
	RenewRatio       float64       `yaml:"renew_ratio"`
	RetryInterval    time.Duration `yaml:"retry_interval"`
	RequestTimeout   time.Duration `yaml:"request_timeout"`
	Observe          ObserveConfig `yaml:"observe"`
	LogLevel         string        `yaml:"log_level"`
	LogFormat        string        `yaml:"log_format"`
}

// Load reads, applies defaults, resolves environment references, and validates a server config file.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(data)
}

// Parse decodes YAML server configuration, applies defaults, resolves env references, and validates fail-closed.
func Parse(data []byte) (Config, error) {
	var cfg Config
	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config yaml: %w", err)
	}
	cfg.ApplyDefaults()
	cfg.ResolveEnv()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ApplyDefaults fills omitted optional configuration values.
func (c *Config) ApplyDefaults() {
	if c.Server.WorkloadListen == "" && c.Server.AdminListen == "" {
		c.Server.WorkloadListen = defaultWorkloadListen
		c.Server.AdminListen = defaultAdminListen
	}
	if c.Server.RateLimitPerMin <= 0 {
		c.Server.RateLimitPerMin = defaultRateLimitPerMin
	}
	if c.Server.AdminRateLimitPerMin <= 0 {
		c.Server.AdminRateLimitPerMin = defaultAdminRateLimitPerMin
	}
	if c.Server.AuthRateLimitPerMin <= 0 {
		c.Server.AuthRateLimitPerMin = defaultAuthRateLimitPerMin
	}
	if c.Server.MaxBodyBytes <= 0 {
		c.Server.MaxBodyBytes = defaultMaxBodyBytes
	}
	if c.Storage.MaxObjectBytes <= 0 {
		c.Storage.MaxObjectBytes = defaultMaxObjectBytes
	}
	if c.Server.DefaultVersionLimit <= 0 {
		c.Server.DefaultVersionLimit = defaultVersionLimit
	}
	if c.Server.ShutdownTimeout <= 0 {
		c.Server.ShutdownTimeout = defaultShutdownTimeout
	}
	if c.Storage.Driver == "" {
		c.Storage.Driver = "s3"
	}
	if c.Storage.Region == "" {
		c.Storage.Region = "us-east-1"
	}
	if c.Storage.KEKID == "" {
		c.Storage.KEKID = "kek-v1"
	}
	if c.Auth.DefaultTokenTTL <= 0 {
		c.Auth.DefaultTokenTTL = defaultTokenTTL
	}
	if c.Auth.DefaultMaxTTL <= 0 {
		c.Auth.DefaultMaxTTL = defaultMaxTTL
	}
	if c.Auth.TailscaleWhoIs.SocketPath == "" {
		c.Auth.TailscaleWhoIs.SocketPath = defaultTailscaleSocket
	}
	if c.Audit.RingSize <= 0 {
		c.Audit.RingSize = defaultAuditRingSize
	}
	if c.Audit.FlushInterval <= 0 {
		c.Audit.FlushInterval = defaultAuditFlushEvery
	}
	if c.Audit.FlushBatchSize <= 0 {
		c.Audit.FlushBatchSize = defaultAuditFlushBatch
	}
	c.Observe.ApplyDefaults()
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.LogFormat == "" {
		c.LogFormat = "text"
	}
}

// ResolveEnv resolves *_env secret fields from process environment variables.
func (c *Config) ResolveEnv() {
	if c.Storage.AccessKey == "" && c.Storage.AccessKeyEnv != "" {
		c.Storage.AccessKey = strings.TrimSpace(os.Getenv(c.Storage.AccessKeyEnv))
	}
	if c.Storage.SecretKey == "" && c.Storage.SecretKeyEnv != "" {
		c.Storage.SecretKey = strings.TrimSpace(os.Getenv(c.Storage.SecretKeyEnv))
	}
	if c.Storage.KEK == "" && c.Storage.KEKEnv != "" {
		c.Storage.KEK = strings.TrimSpace(os.Getenv(c.Storage.KEKEnv))
	}
	if c.Auth.BootstrapAdminToken == "" && c.Auth.BootstrapAdminTokenEnv != "" {
		c.Auth.BootstrapAdminToken = strings.TrimSpace(os.Getenv(c.Auth.BootstrapAdminTokenEnv))
	}
	c.Observe.ResolveEnv()
}

// Validate checks configuration fail-closed before startup.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Server.WorkloadListen) == "" && strings.TrimSpace(c.Server.AdminListen) == "" {
		return errors.New("config: at least one of server.workload_listen or server.admin_listen must be set")
	}
	if c.Server.PublicURL != "" {
		parsed, err := url.Parse(c.Server.PublicURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("config: server.public_url %q must be a valid http(s) URL", c.Server.PublicURL)
		}
	}
	for _, rawProxy := range c.Server.TrustedProxies {
		if _, err := netip.ParsePrefix(rawProxy); err != nil {
			if _, addrErr := netip.ParseAddr(rawProxy); addrErr != nil {
				return fmt.Errorf("config: invalid server.trusted_proxies entry %q", rawProxy)
			}
		}
	}
	switch c.Storage.Driver {
	case "s3":
		if strings.TrimSpace(c.Storage.Endpoint) == "" {
			return errors.New("config: storage.endpoint is required for s3 driver")
		}
		if strings.TrimSpace(c.Storage.Bucket) == "" {
			return errors.New("config: storage.bucket is required for s3 driver")
		}
		if strings.TrimSpace(c.Storage.AccessKey) == "" || strings.TrimSpace(c.Storage.SecretKey) == "" {
			return errors.New("config: storage access_key and secret_key (or *_env) are required for s3 driver")
		}
	case "file":
		if strings.TrimSpace(c.Storage.FileDir) == "" {
			return errors.New("config: storage.file_dir is required for file driver")
		}
	case "memory":
	default:
		return fmt.Errorf("config: unsupported storage.driver %q (supported: s3, file, memory)", c.Storage.Driver)
	}
	if strings.TrimSpace(c.Storage.KEKFile) == "" && strings.TrimSpace(c.Storage.KEK) == "" {
		return errors.New("config: master key is required via storage.kek_file, storage.kek_env, or storage.kek")
	}
	if c.Auth.DefaultTokenTTL > c.Auth.DefaultMaxTTL {
		return errors.New("config: auth.default_token_ttl cannot exceed auth.default_max_ttl")
	}
	if c.Auth.TailscaleWhoIs.Enabled && len(c.Auth.TailscaleWhoIs.AllowedLogins) == 0 {
		return errors.New("config: auth.tailscale_whois.allowed_logins must be non-empty when enabled")
	}
	for _, rawProxy := range c.Auth.TailscaleWhoIs.TrustedProxyCIDRs {
		if _, err := netip.ParsePrefix(rawProxy); err != nil {
			if _, addrErr := netip.ParseAddr(rawProxy); addrErr != nil {
				return fmt.Errorf("config: invalid auth.tailscale_whois.trusted_proxy_cidrs entry %q", rawProxy)
			}
		}
	}
	// Identity headers are only as trustworthy as the connection that carries them, so
	// header mode stays closed until the operator names the proxy addresses explicitly.
	if c.Auth.TailscaleWhoIs.Enabled && c.Auth.TailscaleWhoIs.TrustProxyHeaders &&
		len(c.Auth.TailscaleWhoIs.TrustedProxyCIDRs) == 0 {
		return errors.New("config: auth.tailscale_whois.trusted_proxy_cidrs must be non-empty when trust_proxy_headers is true")
	}
	if err := c.Observe.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// ApplyDefaults fills omitted optional Observe configuration values.
func (o *ObserveConfig) ApplyDefaults() {
	if o.MetricsInterval == 0 {
		o.MetricsInterval = defaultObserveMetricsInt
	}
}

// ResolveEnv resolves observe.project_key_env from process environment variables.
func (o *ObserveConfig) ResolveEnv() {
	if o.ProjectKey == "" && o.ProjectKeyEnv != "" {
		o.ProjectKey = strings.TrimSpace(os.Getenv(o.ProjectKeyEnv))
	}
}

// Validate checks ObserveConfig fail-closed, delegating SDK field validation
// to observe.Config.Validate when enabled.
func (o *ObserveConfig) Validate() error {
	if o.QueueSize < 0 {
		return errors.New("observe.queue_size must not be negative")
	}
	if o.BatchSize < 0 {
		return errors.New("observe.batch_size must not be negative")
	}
	if o.FlushInterval < 0 {
		return errors.New("observe.flush_interval must not be negative")
	}
	if o.RequestTimeout < 0 {
		return errors.New("observe.request_timeout must not be negative")
	}
	if o.MaxAttempts < 0 {
		return errors.New("observe.max_attempts must not be negative")
	}
	if o.MetricsInterval < 0 {
		return errors.New("observe.metrics_interval must not be negative")
	}
	if trimmedLevel := strings.ToLower(strings.TrimSpace(o.LogLevel)); trimmedLevel != "" {
		switch trimmedLevel {
		case "trace", "debug", "info", "warn", "warning", "error":
		default:
			return fmt.Errorf("observe.log_level %q must be trace, debug, info, warn, or error", o.LogLevel)
		}
	}
	if !o.Enabled {
		return nil
	}

	sdkConfig := observe.Config{
		Endpoint:       o.Endpoint,
		ProjectID:      o.ProjectID,
		ProjectKey:     o.ProjectKey,
		Service:        o.Service,
		ServerID:       o.ServerID,
		Environment:    o.Environment,
		Release:        o.Release,
		QueueSize:      o.QueueSize,
		BatchSize:      o.BatchSize,
		FlushInterval:  o.FlushInterval,
		RequestTimeout: o.RequestTimeout,
		MaxAttempts:    o.MaxAttempts,
	}
	if err := sdkConfig.Validate(); err != nil {
		return fmt.Errorf("observe: %w", err)
	}
	return nil
}

// ResolveKEK reads and decodes the 32-byte Master Key (KEK) from kek_file or kek.
func (c *Config) ResolveKEK() ([]byte, error) {
	raw := strings.TrimSpace(c.Storage.KEK)
	if raw == "" && strings.TrimSpace(c.Storage.KEKFile) != "" {
		data, err := os.ReadFile(c.Storage.KEKFile)
		if err != nil {
			return nil, fmt.Errorf("read master key file %q: %w", c.Storage.KEKFile, err)
		}
		raw = strings.TrimSpace(string(data))
	}
	return DecodeMasterKey(raw)
}

// DecodeMasterKey parses a 32-byte master key encoded as hex (64 chars) or base64.
func DecodeMasterKey(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, errors.New("master key is empty")
	}
	if len(trimmed) == requiredMasterKeyByteLen*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == requiredMasterKeyByteLen {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) == requiredMasterKeyByteLen {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("master key must decode to exactly %d bytes (64 hex chars or base64)", requiredMasterKeyByteLen)
}

// LoadAgent reads and validates an agent broker configuration file.
func LoadAgent(path string) (AgentConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return AgentConfig{}, fmt.Errorf("read agent config %q: %w", path, err)
	}
	return ParseAgent(data)
}

// ParseAgent decodes, applies defaults, resolves credential files, and validates an AgentConfig.
func ParseAgent(data []byte) (AgentConfig, error) {
	var cfg AgentConfig
	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return AgentConfig{}, fmt.Errorf("decode agent config yaml: %w", err)
	}
	if cfg.SinkMode == 0 {
		cfg.SinkMode = defaultAgentSinkMode
	}
	if cfg.RenewRatio <= 0 || cfg.RenewRatio >= 1 {
		cfg.RenewRatio = defaultAgentRenewRatio
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = defaultAgentRetryEvery
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = defaultAgentReqTimeout
	}
	cfg.Observe.ApplyDefaults()
	cfg.Observe.ResolveEnv()
	if err := cfg.ResolveCredentials(); err != nil {
		return AgentConfig{}, err
	}
	if err := cfg.Validate(); err != nil {
		return AgentConfig{}, err
	}
	return cfg, nil
}

// ResolveCredentials reads client_id_file and client_secret_file when inline values are omitted.
func (a *AgentConfig) ResolveCredentials() error {
	if strings.TrimSpace(a.ClientID) == "" && strings.TrimSpace(a.ClientIDFile) != "" {
		data, err := os.ReadFile(a.ClientIDFile)
		if err != nil {
			return fmt.Errorf("read client_id_file %q: %w", a.ClientIDFile, err)
		}
		a.ClientID = strings.TrimSpace(string(data))
	}
	if strings.TrimSpace(a.ClientSecret) == "" && strings.TrimSpace(a.ClientSecretFile) != "" {
		data, err := os.ReadFile(a.ClientSecretFile)
		if err != nil {
			return fmt.Errorf("read client_secret_file %q: %w", a.ClientSecretFile, err)
		}
		a.ClientSecret = strings.TrimSpace(string(data))
	}
	return nil
}

// Validate verifies required fields on AgentConfig.
func (a *AgentConfig) Validate() error {
	parsed, err := url.Parse(strings.TrimSpace(a.URL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("agent config: url %q must be a valid http(s) URL", a.URL)
	}
	if strings.TrimSpace(a.ClientID) == "" {
		return errors.New("agent config: client_id or client_id_file is required")
	}
	if strings.TrimSpace(a.ClientSecret) == "" {
		return errors.New("agent config: client_secret or client_secret_file is required")
	}
	if strings.TrimSpace(a.SinkPath) == "" {
		return errors.New("agent config: sink_path is required")
	}
	if err := a.Observe.Validate(); err != nil {
		return fmt.Errorf("agent config: %w", err)
	}
	return nil
}

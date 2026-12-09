// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package config_test

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cafecito-games/boveda/server/internal/config"
)

func sampleMasterKeyBytes() []byte {
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 1)
	}
	return key
}

func TestParseAndDefaults(t *testing.T) {
	hexKey := hex.EncodeToString(sampleMasterKeyBytes())
	yamlConfig := []byte(`
storage:
  driver: memory
  kek: ` + hexKey + `
`)

	cfg, err := config.Parse(yamlConfig)
	require.NoError(t, err)

	assert.Equal(t, "127.0.0.1:8443", cfg.Server.WorkloadListen)
	assert.Equal(t, "127.0.0.1:8444", cfg.Server.AdminListen)
	assert.Equal(t, 120, cfg.Server.RateLimitPerMin)
	assert.Equal(t, int64(4<<20), cfg.Server.MaxBodyBytes)
	assert.Equal(t, 25, cfg.Server.DefaultVersionLimit)
	assert.Equal(t, 15*time.Second, cfg.Server.ShutdownTimeout)
	assert.Equal(t, "memory", cfg.Storage.Driver)
	assert.Equal(t, "us-east-1", cfg.Storage.Region)
	assert.Equal(t, "kek-v1", cfg.Storage.KEKID)
	assert.Equal(t, 15*time.Minute, cfg.Auth.DefaultTokenTTL)
	assert.Equal(t, 2*time.Hour, cfg.Auth.DefaultMaxTTL)
	assert.Equal(t, 2000, cfg.Audit.RingSize)
	assert.Equal(t, 30*time.Second, cfg.Audit.FlushInterval)
	assert.Equal(t, 500, cfg.Audit.FlushBatchSize)
	assert.Equal(t, "info", cfg.LogLevel)
	assert.Equal(t, "text", cfg.LogFormat)

	resolvedKey, err := cfg.ResolveKEK()
	require.NoError(t, err)
	assert.Equal(t, sampleMasterKeyBytes(), resolvedKey)
}

func TestParseRejectsUnknownFields(t *testing.T) {
	yamlConfig := []byte(`
storage:
  driver: memory
  unknown_option: true
`)
	_, err := config.Parse(yamlConfig)
	require.ErrorContains(t, err, "unknown_option")
}

func TestParseResolvesEnvironmentVariables(t *testing.T) {
	t.Setenv("TEST_BOVEDA_S3_ACCESS", "ak-from-env")
	t.Setenv("TEST_BOVEDA_S3_SECRET", "sk-from-env")
	t.Setenv("TEST_BOVEDA_KEK", base64.StdEncoding.EncodeToString(sampleMasterKeyBytes()))
	t.Setenv("TEST_BOVEDA_BOOTSTRAP", "bootstrap-secret-token")

	yamlConfig := []byte(`
server:
  workload_listen: 127.0.0.1:8443
  public_url: https://boveda.example.com
  trusted_proxies:
    - 127.0.0.1
    - 10.0.0.0/8
storage:
  driver: s3
  endpoint: https://us-east-1.linodeobjects.com
  bucket: boveda-prod
  access_key_env: TEST_BOVEDA_S3_ACCESS
  secret_key_env: TEST_BOVEDA_S3_SECRET
  kek_env: TEST_BOVEDA_KEK
auth:
  bootstrap_admin_token_env: TEST_BOVEDA_BOOTSTRAP
`)

	cfg, err := config.Parse(yamlConfig)
	require.NoError(t, err)

	assert.Equal(t, "ak-from-env", cfg.Storage.AccessKey)
	assert.Equal(t, "sk-from-env", cfg.Storage.SecretKey)
	assert.Equal(t, "bootstrap-secret-token", cfg.Auth.BootstrapAdminToken)
	assert.Empty(t, cfg.Server.AdminListen, "expected AdminListen to remain empty when WorkloadListen is explicitly set")

	kek, err := cfg.ResolveKEK()
	require.NoError(t, err)
	assert.Equal(t, sampleMasterKeyBytes(), kek)
}

func TestLoadFromFileAndResolveKEKFile(t *testing.T) {
	dir := t.TempDir()
	kekPath := filepath.Join(dir, "master.key")
	require.NoError(t, os.WriteFile(kekPath, []byte(base64.RawURLEncoding.EncodeToString(sampleMasterKeyBytes())+"\n"), 0o600))

	configPath := filepath.Join(dir, "boveda.yaml")
	yamlBody := "storage:\n  driver: file\n  file_dir: " + filepath.Join(dir, "data") + "\n  kek_file: " + kekPath + "\n"
	require.NoError(t, os.WriteFile(configPath, []byte(yamlBody), 0o600))

	cfg, err := config.Load(configPath)
	require.NoError(t, err)
	assert.Equal(t, "file", cfg.Storage.Driver)

	kek, err := cfg.ResolveKEK()
	require.NoError(t, err)
	assert.Equal(t, sampleMasterKeyBytes(), kek)

	_, err = config.Load(filepath.Join(dir, "missing.yaml"))
	require.Error(t, err, "expected error loading nonexistent config file")
}

func TestConfigValidationFailures(t *testing.T) {
	validKey := hex.EncodeToString(sampleMasterKeyBytes())

	cases := []struct {
		name      string
		mutate    func(*config.Config)
		expectErr string
	}{
		{
			name: "no listeners configured",
			mutate: func(c *config.Config) {
				c.Server.WorkloadListen = ""
				c.Server.AdminListen = ""
			},
			expectErr: "at least one",
		},
		{
			name: "invalid public URL",
			mutate: func(c *config.Config) {
				c.Server.PublicURL = "ftp://example.com"
			},
			expectErr: "public_url",
		},
		{
			name: "invalid trusted proxy",
			mutate: func(c *config.Config) {
				c.Server.TrustedProxies = []string{"not-an-ip"}
			},
			expectErr: "trusted_proxies",
		},
		{
			name: "tailscale proxy header mode without trusted proxies",
			mutate: func(c *config.Config) {
				c.Auth.TailscaleWhoIs = config.TailscaleWhoIsConfig{
					Enabled:           true,
					TrustProxyHeaders: true,
					AllowedLogins:     []string{"operator@example.com"},
				}
			},
			expectErr: "trusted_proxy_cidrs",
		},
		{
			name: "invalid tailscale trusted proxy entry",
			mutate: func(c *config.Config) {
				c.Auth.TailscaleWhoIs = config.TailscaleWhoIsConfig{
					Enabled:           true,
					TrustProxyHeaders: true,
					TrustedProxyCIDRs: []string{"not-an-ip"},
					AllowedLogins:     []string{"operator@example.com"},
				}
			},
			expectErr: "trusted_proxy_cidrs",
		},
		{
			name: "s3 missing endpoint",
			mutate: func(c *config.Config) {
				c.Storage.Driver = "s3"
				c.Storage.Bucket = "bucket"
				c.Storage.AccessKey = "a"
				c.Storage.SecretKey = "s"
			},
			expectErr: "storage.endpoint",
		},
		{
			name: "s3 missing bucket",
			mutate: func(c *config.Config) {
				c.Storage.Driver = "s3"
				c.Storage.Endpoint = "https://s3.example.com"
				c.Storage.AccessKey = "a"
				c.Storage.SecretKey = "s"
			},
			expectErr: "storage.bucket",
		},
		{
			name: "s3 missing credentials",
			mutate: func(c *config.Config) {
				c.Storage.Driver = "s3"
				c.Storage.Endpoint = "https://s3.example.com"
				c.Storage.Bucket = "bucket"
			},
			expectErr: "access_key",
		},
		{
			name: "file missing file_dir",
			mutate: func(c *config.Config) {
				c.Storage.Driver = "file"
				c.Storage.FileDir = ""
			},
			expectErr: "file_dir",
		},
		{
			name: "unsupported driver",
			mutate: func(c *config.Config) {
				c.Storage.Driver = "postgres"
			},
			expectErr: "unsupported storage.driver",
		},
		{
			name: "missing master key",
			mutate: func(c *config.Config) {
				c.Storage.KEK = ""
				c.Storage.KEKFile = ""
			},
			expectErr: "master key is required",
		},
		{
			name: "token TTL exceeds max TTL",
			mutate: func(c *config.Config) {
				c.Auth.DefaultTokenTTL = 3 * time.Hour
				c.Auth.DefaultMaxTTL = 1 * time.Hour
			},
			expectErr: "cannot exceed",
		},
		{
			name: "tailscale whois enabled without allowed logins",
			mutate: func(c *config.Config) {
				c.Auth.TailscaleWhoIs.Enabled = true
				c.Auth.TailscaleWhoIs.AllowedLogins = nil
			},
			expectErr: "allowed_logins",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := config.Config{
				Storage: config.StorageConfig{
					Driver: "memory",
					KEK:    validKey,
				},
			}
			cfg.ApplyDefaults()
			testCase.mutate(&cfg)

			err := cfg.Validate()
			require.ErrorContains(t, err, testCase.expectErr)
		})
	}
}

func TestDecodeMasterKeyFormats(t *testing.T) {
	expected := sampleMasterKeyBytes()
	encodings := []string{
		hex.EncodeToString(expected),
		base64.StdEncoding.EncodeToString(expected),
		base64.RawStdEncoding.EncodeToString(expected),
		base64.URLEncoding.EncodeToString(expected),
		base64.RawURLEncoding.EncodeToString(expected),
	}

	for _, encoded := range encodings {
		decoded, err := config.DecodeMasterKey("  " + encoded + "\n")
		require.NoError(t, err, "DecodeMasterKey(%q)", encoded)
		assert.Equal(t, expected, decoded, "DecodeMasterKey(%q)", encoded)
	}

	_, err := config.DecodeMasterKey("")
	require.Error(t, err, "expected error for empty master key")

	_, err = config.DecodeMasterKey("too-short")
	require.Error(t, err, "expected error for short master key")
}

func TestLoadAndParseAgentConfig(t *testing.T) {
	dir := t.TempDir()
	clientIDFile := filepath.Join(dir, "client_id")
	clientSecretFile := filepath.Join(dir, "client_secret")
	require.NoError(t, os.WriteFile(clientIDFile, []byte("client-123\n"), 0o600))
	require.NoError(t, os.WriteFile(clientSecretFile, []byte("bvd_sec_supersecret\n"), 0o600))

	agentFile := filepath.Join(dir, "agent.yaml")
	agentYAML := "url: https://boveda.example.com\n" +
		"client_id_file: " + clientIDFile + "\n" +
		"client_secret_file: " + clientSecretFile + "\n" +
		"sink_path: /run/boveda/token\n"
	require.NoError(t, os.WriteFile(agentFile, []byte(agentYAML), 0o600))

	agentCfg, err := config.LoadAgent(agentFile)
	require.NoError(t, err)
	assert.Equal(t, "https://boveda.example.com", agentCfg.URL)
	assert.Equal(t, "client-123", agentCfg.ClientID)
	assert.Equal(t, "bvd_sec_supersecret", agentCfg.ClientSecret)
	assert.Equal(t, uint32(0o640), agentCfg.SinkMode)
	assert.InDelta(t, 0.7, agentCfg.RenewRatio, 0.0001)
	assert.Equal(t, 5*time.Second, agentCfg.RetryInterval)
	assert.Equal(t, 15*time.Second, agentCfg.RequestTimeout)

	t.Run("missing credential file fails", func(t *testing.T) {
		_, err := config.ParseAgent([]byte(`
url: https://boveda.example.com
client_id_file: /nonexistent/id
client_secret: secret
sink_path: /run/boveda/token
`))
		require.Error(t, err, "expected error for missing client_id_file")
	})

	t.Run("invalid URL or missing fields fail", func(t *testing.T) {
		invalidConfigs := []string{
			"url: not-a-url\nclient_id: a\nclient_secret: b\nsink_path: /tmp/tok\n",
			"url: https://boveda.example.com\nclient_secret: b\nsink_path: /tmp/tok\n",
			"url: https://boveda.example.com\nclient_id: a\nsink_path: /tmp/tok\n",
			"url: https://boveda.example.com\nclient_id: a\nclient_secret: b\n",
		}
		for _, raw := range invalidConfigs {
			_, err := config.ParseAgent([]byte(raw))
			assert.Error(t, err, "expected ParseAgent to reject %q", raw)
		}
	})
}

func TestObserveConfigParseAndValidation(t *testing.T) {
	t.Setenv("TEST_OBSERVE_KEY", "obs_pub_key_123")
	hexKey := hex.EncodeToString(sampleMasterKeyBytes())

	yamlConfig := []byte(`
storage:
  driver: memory
  kek: ` + hexKey + `
observe:
  enabled: true
  endpoint: https://observe.example.com/ingest
  project_id: boveda
  project_key_env: TEST_OBSERVE_KEY
  service: boveda-prod
  server_id: vault-1
  environment: production
  release: boveda@1.2.3
  log_level: debug
  add_source: true
  metrics_interval: 15s
  queue_size: 2048
  batch_size: 50
  flush_interval: 2s
  request_timeout: 5s
  max_attempts: 4
`)
	cfg, err := config.Parse(yamlConfig)
	require.NoError(t, err)
	assert.True(t, cfg.Observe.Enabled)
	assert.Equal(t, "https://observe.example.com/ingest", cfg.Observe.Endpoint)
	assert.Equal(t, "boveda", cfg.Observe.ProjectID)
	assert.Equal(t, "obs_pub_key_123", cfg.Observe.ProjectKey)
	assert.Equal(t, "boveda-prod", cfg.Observe.Service)
	assert.Equal(t, "vault-1", cfg.Observe.ServerID)
	assert.Equal(t, "production", cfg.Observe.Environment)
	assert.Equal(t, "boveda@1.2.3", cfg.Observe.Release)
	assert.Equal(t, "debug", cfg.Observe.LogLevel)
	assert.True(t, cfg.Observe.AddSource)
	assert.Equal(t, 15*time.Second, cfg.Observe.MetricsInterval)
	assert.Equal(t, 2048, cfg.Observe.QueueSize)
	assert.Equal(t, 50, cfg.Observe.BatchSize)
	assert.Equal(t, 2*time.Second, cfg.Observe.FlushInterval)
	assert.Equal(t, 5*time.Second, cfg.Observe.RequestTimeout)
	assert.Equal(t, 4, cfg.Observe.MaxAttempts)

	t.Run("agent observe env resolution", func(t *testing.T) {
		agentCfg, err := config.ParseAgent([]byte(`
url: https://boveda.example.com
client_id: client-1
client_secret: secret-1
sink_path: /run/boveda/token
observe:
  enabled: true
  endpoint: http://127.0.0.1:8080
  project_id: "1"
  project_key_env: TEST_OBSERVE_KEY
`))
		require.NoError(t, err)
		assert.True(t, agentCfg.Observe.Enabled)
		assert.Equal(t, "obs_pub_key_123", agentCfg.Observe.ProjectKey)
		assert.Equal(t, 30*time.Second, agentCfg.Observe.MetricsInterval)
	})

	t.Run("validation failures", func(t *testing.T) {
		cases := []struct {
			name      string
			observe   config.ObserveConfig
			expectErr string
		}{
			{
				name:      "missing endpoint",
				observe:   config.ObserveConfig{Enabled: true, ProjectID: "1", ProjectKey: "k"},
				expectErr: "Endpoint",
			},
			{
				name:      "endpoint with userinfo",
				observe:   config.ObserveConfig{Enabled: true, Endpoint: "https://user:pass@observe.example.com", ProjectID: "1", ProjectKey: "k"},
				expectErr: "userinfo",
			},
			{
				name:      "endpoint with query",
				observe:   config.ObserveConfig{Enabled: true, Endpoint: "https://observe.example.com?a=1", ProjectID: "1", ProjectKey: "k"},
				expectErr: "query string",
			},
			{
				name:      "endpoint with fragment",
				observe:   config.ObserveConfig{Enabled: true, Endpoint: "https://observe.example.com#frag", ProjectID: "1", ProjectKey: "k"},
				expectErr: "fragment",
			},
			{
				name:      "missing project id",
				observe:   config.ObserveConfig{Enabled: true, Endpoint: "https://observe.example.com", ProjectKey: "k"},
				expectErr: "ProjectID",
			},
			{
				name:      "invalid project id with slash",
				observe:   config.ObserveConfig{Enabled: true, Endpoint: "https://observe.example.com", ProjectID: "a/b", ProjectKey: "k"},
				expectErr: "ProjectID",
			},
			{
				name:      "missing project key",
				observe:   config.ObserveConfig{Enabled: true, Endpoint: "https://observe.example.com", ProjectID: "1"},
				expectErr: "ProjectKey",
			},
			{
				name:      "invalid log level",
				observe:   config.ObserveConfig{LogLevel: "verbose"},
				expectErr: "observe.log_level",
			},
			{
				name:      "negative queue size",
				observe:   config.ObserveConfig{QueueSize: -1},
				expectErr: "observe.queue_size",
			},
			{
				name:      "negative metrics interval",
				observe:   config.ObserveConfig{MetricsInterval: -time.Second},
				expectErr: "observe.metrics_interval",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := tc.observe.Validate()
				require.ErrorContains(t, err, tc.expectErr)
			})
		}
	})
}

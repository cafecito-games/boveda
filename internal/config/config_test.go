// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package config_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cafecito-games/boveda/internal/config"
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
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if cfg.Server.WorkloadListen != "127.0.0.1:8443" {
		t.Fatalf("unexpected WorkloadListen: %q", cfg.Server.WorkloadListen)
	}
	if cfg.Server.AdminListen != "127.0.0.1:8444" {
		t.Fatalf("unexpected AdminListen: %q", cfg.Server.AdminListen)
	}
	if cfg.Server.RateLimitPerMin != 120 {
		t.Fatalf("unexpected RateLimitPerMin: %d", cfg.Server.RateLimitPerMin)
	}
	if cfg.Server.MaxBodyBytes != 4<<20 {
		t.Fatalf("unexpected MaxBodyBytes: %d", cfg.Server.MaxBodyBytes)
	}
	if cfg.Server.DefaultVersionLimit != 25 {
		t.Fatalf("unexpected DefaultVersionLimit: %d", cfg.Server.DefaultVersionLimit)
	}
	if cfg.Server.ShutdownTimeout != 15*time.Second {
		t.Fatalf("unexpected ShutdownTimeout: %v", cfg.Server.ShutdownTimeout)
	}
	if cfg.Storage.Driver != "memory" || cfg.Storage.Region != "us-east-1" || cfg.Storage.KEKID != "kek-v1" {
		t.Fatalf("unexpected storage defaults: %+v", cfg.Storage)
	}
	if cfg.Auth.DefaultTokenTTL != 15*time.Minute || cfg.Auth.DefaultMaxTTL != 2*time.Hour {
		t.Fatalf("unexpected auth defaults: %+v", cfg.Auth)
	}
	if cfg.Audit.RingSize != 2000 || cfg.Audit.FlushInterval != 30*time.Second || cfg.Audit.FlushBatchSize != 500 {
		t.Fatalf("unexpected audit defaults: %+v", cfg.Audit)
	}
	if cfg.LogLevel != "info" || cfg.LogFormat != "text" {
		t.Fatalf("unexpected log defaults: level=%q format=%q", cfg.LogLevel, cfg.LogFormat)
	}

	resolvedKey, err := cfg.ResolveKEK()
	if err != nil {
		t.Fatalf("ResolveKEK failed: %v", err)
	}
	if !bytes.Equal(resolvedKey, sampleMasterKeyBytes()) {
		t.Fatalf("resolved KEK mismatch")
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	yamlConfig := []byte(`
storage:
  driver: memory
  unknown_option: true
`)
	_, err := config.Parse(yamlConfig)
	if err == nil || !strings.Contains(err.Error(), "unknown_option") {
		t.Fatalf("expected unknown_option decode error, got %v", err)
	}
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
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if cfg.Storage.AccessKey != "ak-from-env" || cfg.Storage.SecretKey != "sk-from-env" {
		t.Fatalf("expected env credentials to resolve: %+v", cfg.Storage)
	}
	if cfg.Auth.BootstrapAdminToken != "bootstrap-secret-token" {
		t.Fatalf("unexpected bootstrap token: %q", cfg.Auth.BootstrapAdminToken)
	}
	if cfg.Server.AdminListen != "" {
		t.Fatalf("expected AdminListen to remain empty when WorkloadListen is explicitly set, got %q", cfg.Server.AdminListen)
	}

	kek, err := cfg.ResolveKEK()
	if err != nil {
		t.Fatalf("ResolveKEK failed: %v", err)
	}
	if !bytes.Equal(kek, sampleMasterKeyBytes()) {
		t.Fatal("resolved KEK mismatch")
	}
}

func TestLoadFromFileAndResolveKEKFile(t *testing.T) {
	dir := t.TempDir()
	kekPath := filepath.Join(dir, "master.key")
	if err := os.WriteFile(kekPath, []byte(base64.RawURLEncoding.EncodeToString(sampleMasterKeyBytes())+"\n"), 0o600); err != nil {
		t.Fatalf("write kek file: %v", err)
	}

	configPath := filepath.Join(dir, "boveda.yaml")
	yamlBody := "storage:\n  driver: file\n  file_dir: " + filepath.Join(dir, "data") + "\n  kek_file: " + kekPath + "\n"
	if err := os.WriteFile(configPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Storage.Driver != "file" {
		t.Fatalf("expected file driver, got %q", cfg.Storage.Driver)
	}

	kek, err := cfg.ResolveKEK()
	if err != nil {
		t.Fatalf("ResolveKEK from file failed: %v", err)
	}
	if !bytes.Equal(kek, sampleMasterKeyBytes()) {
		t.Fatal("resolved KEK from file mismatch")
	}

	if _, err := config.Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("expected error loading nonexistent config file")
	}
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
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", testCase.expectErr)
			}
			if !strings.Contains(err.Error(), testCase.expectErr) {
				t.Fatalf("expected error containing %q, got %q", testCase.expectErr, err.Error())
			}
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
		if err != nil {
			t.Fatalf("DecodeMasterKey(%q) failed: %v", encoded, err)
		}
		if !bytes.Equal(decoded, expected) {
			t.Fatalf("DecodeMasterKey(%q) mismatch", encoded)
		}
	}

	if _, err := config.DecodeMasterKey(""); err == nil {
		t.Fatal("expected error for empty master key")
	}
	if _, err := config.DecodeMasterKey("too-short"); err == nil {
		t.Fatal("expected error for short master key")
	}
}

func TestLoadAndParseAgentConfig(t *testing.T) {
	dir := t.TempDir()
	clientIDFile := filepath.Join(dir, "client_id")
	clientSecretFile := filepath.Join(dir, "client_secret")
	if err := os.WriteFile(clientIDFile, []byte("client-123\n"), 0o600); err != nil {
		t.Fatalf("write client_id_file: %v", err)
	}
	if err := os.WriteFile(clientSecretFile, []byte("bvd_sec_supersecret\n"), 0o600); err != nil {
		t.Fatalf("write client_secret_file: %v", err)
	}

	agentFile := filepath.Join(dir, "agent.yaml")
	agentYAML := "url: https://boveda.example.com\n" +
		"client_id_file: " + clientIDFile + "\n" +
		"client_secret_file: " + clientSecretFile + "\n" +
		"sink_path: /run/boveda/token\n"
	if err := os.WriteFile(agentFile, []byte(agentYAML), 0o600); err != nil {
		t.Fatalf("write agent.yaml: %v", err)
	}

	agentCfg, err := config.LoadAgent(agentFile)
	if err != nil {
		t.Fatalf("LoadAgent failed: %v", err)
	}
	if agentCfg.URL != "https://boveda.example.com" || agentCfg.ClientID != "client-123" || agentCfg.ClientSecret != "bvd_sec_supersecret" {
		t.Fatalf("unexpected parsed agent credentials: %+v", agentCfg)
	}
	if agentCfg.SinkMode != 0o640 || math.Abs(agentCfg.RenewRatio-0.7) > 0.0001 || agentCfg.RetryInterval != 5*time.Second || agentCfg.RequestTimeout != 15*time.Second {
		t.Fatalf("unexpected agent defaults: %+v", agentCfg)
	}

	t.Run("missing credential file fails", func(t *testing.T) {
		_, err := config.ParseAgent([]byte(`
url: https://boveda.example.com
client_id_file: /nonexistent/id
client_secret: secret
sink_path: /run/boveda/token
`))
		if err == nil {
			t.Fatal("expected error for missing client_id_file")
		}
	})

	t.Run("invalid URL or missing fields fail", func(t *testing.T) {
		invalidConfigs := []string{
			"url: not-a-url\nclient_id: a\nclient_secret: b\nsink_path: /tmp/tok\n",
			"url: https://boveda.example.com\nclient_secret: b\nsink_path: /tmp/tok\n",
			"url: https://boveda.example.com\nclient_id: a\nsink_path: /tmp/tok\n",
			"url: https://boveda.example.com\nclient_id: a\nclient_secret: b\n",
		}
		for _, raw := range invalidConfigs {
			if _, err := config.ParseAgent([]byte(raw)); err == nil {
				t.Errorf("expected ParseAgent to reject %q", raw)
			}
		}
	})
}

// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
	"github.com/cafecito-games/boveda/server/internal/model"
)

func canonicalTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	if err == nil && resolved != "" {
		return resolved
	}
	return dir
}

func runAgentSafeCLI(
	t *testing.T,
	stdin string,
	fsCfg *agentSafeFSConfig,
	now time.Time,
	args ...string,
) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := newCLIApp(strings.NewReader(stdin), &stdout, &stderr)
	app.agentSafeFS = fsCfg
	if !now.IsZero() {
		app.nowFunc = func() time.Time { return now }
	}
	code := app.execute(context.Background(), args)
	return code, stdout.String(), stderr.String()
}

func writeTestAgentSafePolicy(t *testing.T, rootDir string, policyDoc agentSafePolicy) (string, *agentSafeFSConfig) {
	t.Helper()
	policyDir := filepath.Join(rootDir, "etc-boveda")
	require.NoError(t, os.MkdirAll(policyDir, 0o755))
	require.NoError(t, os.Chmod(rootDir, 0o755))
	require.NoError(t, os.Chmod(policyDir, 0o755))

	encoded, err := json.MarshalIndent(policyDoc, "", "  ")
	require.NoError(t, err)
	policyPath := filepath.Join(policyDir, "agent-safe.json")
	require.NoError(t, os.WriteFile(policyPath, encoded, 0o644))
	require.NoError(t, os.Chmod(policyPath, 0o644))

	return policyPath, &agentSafeFSConfig{
		policyPath:             policyPath,
		allowCurrentUserWithin: rootDir,
	}
}

func writeTestTokenFile(t *testing.T, token string) string {
	t.Helper()
	dir := canonicalTempDir(t)
	tokenFile := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(token+"\n"), 0o600))
	return tokenFile
}

func buildSyntheticConsumerBinary(t *testing.T, dir string) (string, string) {
	t.Helper()
	srcDir := filepath.Join(t.TempDir(), "consumer-src")
	require.NoError(t, os.MkdirAll(srcDir, 0o755))
	src := `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func main() {
	// Always print sentinel secrets to both stdout and stderr to prove stream suppression.
	fmt.Println("CHILD_STDOUT_SENTINEL_LEAK_9999 " + os.Getenv("API_KEY"))
	fmt.Fprintln(os.Stderr, "CHILD_STDERR_SENTINEL_LEAK_8888 "+os.Getenv("API_KEY"))

	outPath := os.Getenv("RECORD_PATH")
	for index := 1; index+1 < len(os.Args); index++ {
		if os.Args[index] == "--record-file" {
			outPath = os.Args[index+1]
		}
	}
	if outPath != "" {
		envMap := map[string]string{}
		for _, entry := range os.Environ() {
			k, v, ok := strings.Cut(entry, "=")
			if ok {
				envMap[k] = v
			}
		}
		wd, _ := os.Getwd()
		payload, _ := json.Marshal(map[string]any{
			"args": os.Args[1:],
			"env":  envMap,
			"wd":   wd,
		})
		_ = os.WriteFile(outPath, payload, 0o600)
	}

	if codeStr := os.Getenv("EXIT_CODE"); codeStr != "" {
		if code, err := strconv.Atoi(codeStr); err == nil {
			os.Exit(code)
		}
	}
}
`
	srcPath := filepath.Join(srcDir, "main.go")
	require.NoError(t, os.WriteFile(srcPath, []byte(src), 0o644))

	binName := "synthetic-consumer"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binDir := filepath.Join(dir, "bin")
	require.NoError(t, os.MkdirAll(binDir, 0o755))
	require.NoError(t, os.Chmod(binDir, 0o755))
	binPath := filepath.Join(binDir, binName)

	buildCmd := exec.Command("go", "build", "-o", binPath, srcPath)
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, err := buildCmd.CombinedOutput()
	require.NoError(t, err, "build synthetic consumer: %s", string(output))
	require.NoError(t, os.Chmod(binPath, 0o755))

	raw, err := os.ReadFile(binPath)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	return binPath, hex.EncodeToString(sum[:])
}

func TestAgentSafeEnablementParsingAndPrecedence(t *testing.T) {
	harness := newTestHarness(t)
	tokenFile := writeTestTokenFile(t, harness.bootstrapToken)
	missingPolicy := &agentSafeFSConfig{
		policyPath: filepath.Join(canonicalTempDir(t), "missing-agent-safe.json"),
	}

	// Setup a secret so we can test normal mode vs agent-safe mode on `secret get`.
	harness.mustAdmin("", "project", "create", "demo", "--env", "prod")
	harness.mustAdmin("secret-val", "secret", "set", "API_KEY", "--project", "demo", "--env", "prod", "--stdin")

	// Normal mode disabled via unset / 0 / false allows `secret get`.
	for _, envVal := range []string{"", "0", "false", "FALSE"} {
		t.Run("disabled_env_"+envVal, func(t *testing.T) {
			t.Setenv(envBovedaAgentSafe, envVal)
			code, stdout, stderr := runAgentSafeCLI(t, "", missingPolicy, time.Time{},
				"--url", harness.adminURL, "--token-file", tokenFile,
				"secret", "get", "API_KEY", "--project", "demo", "--env", "prod", "--raw",
			)
			require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
			assert.Equal(t, "secret-val", stdout)
		})
	}

	// Normal mode still allows `--value --agent-safe` as a literal secret value (not misinterpreted as flag).
	t.Run("normal_mode_value_arg_named_agent_safe", func(t *testing.T) {
		t.Setenv(envBovedaAgentSafe, "")
		code, _, stderr := runAgentSafeCLI(t, "", missingPolicy, time.Time{},
			"--url", harness.adminURL, "--token-file", tokenFile,
			"secret", "set", "LITERAL_DASH_VAL", "--project", "demo", "--env", "prod", "--value", "--agent-safe",
		)
		require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	})

	// Affirmative env (1 / true / TRUE) enables agent-safe even when --agent-safe=false or --agent-safe=0 is passed!
	for _, tc := range []struct {
		name     string
		envVal   string
		flagArgs []string
	}{
		{"env_1", "1", nil},
		{"env_true", "true", nil},
		{"env_TRUE", "TRUE", nil},
		{"env_1_cannot_be_overridden_by_false", "1", []string{"--agent-safe=false"}},
		{"env_true_cannot_be_overridden_by_0", "true", []string{"--agent-safe=0"}},
		{"env_0_with_flag_bare", "0", []string{"--agent-safe"}},
		{"env_false_with_flag_1", "false", []string{"--agent-safe=1"}},
		{"env_unset_with_flag_true", "", []string{"--agent-safe=true"}},
		{"flag_true_then_false_stays_enabled", "", []string{"--agent-safe=true", "--agent-safe=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envBovedaAgentSafe, tc.envVal)
			args := append([]string{}, tc.flagArgs...)
			args = append(args, "--json", "--url", harness.adminURL, "--token-file", tokenFile,
				"secret", "get", "API_KEY", "--project", "demo", "--env", "prod")
			code, stdout, stderr := runAgentSafeCLI(t, "", missingPolicy, time.Time{}, args...)
			assert.Equal(t, exitCodeAuth, code, "stdout=%s stderr=%s", stdout, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, reasonOperationDenied)
		})
	}

	// Malformed enablement fails closed with exit 2 and sanitized error (no sentinel leakage).
	sentinel := "SENTINEL_ENABLEMENT_SECRET_XYZ"
	for _, tc := range []struct {
		name   string
		envVal string
		args   []string
	}{
		{"malformed_env_yes", "yes", []string{"--json", "version"}},
		{"malformed_env_whitespace", "   ", []string{"--json", "version"}},
		{"malformed_env_sentinel", sentinel, []string{"--json", "version"}},
		{"malformed_env_t", "t", []string{"version"}},
		{"malformed_flag_sentinel", "", []string{"--agent-safe=" + sentinel, "--json", "version"}},
		{"malformed_flag_2", "", []string{"--json", "version", "--agent-safe=2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envBovedaAgentSafe, tc.envVal)
			code, stdout, stderr := runAgentSafeCLI(t, "", missingPolicy, time.Time{}, tc.args...)
			assert.Equal(t, exitCodeUsage, code, "stdout=%s stderr=%s", stdout, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, reasonInvalidEnablement)
			assert.NotContains(t, stderr, sentinel)
			assert.NotContains(t, stdout, sentinel)
		})
	}
}

func TestAgentSafeEveryCobraCommandBothActivationMethods(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", canonicalTempDir(t))
	isolateVaultEnv(t)

	var requestCount atomic.Int32
	counterServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestCount.Add(1)
		http.Error(writer, `{"error":"unexpected request"}`, http.StatusTeapot)
	}))
	t.Cleanup(counterServer.Close)

	tokenFile := writeTestTokenFile(t, "bvd_test_token")
	missingPolicy := &agentSafeFSConfig{
		policyPath: filepath.Join(canonicalTempDir(t), "nonexistent-agent-safe.json"),
	}

	// Build full command tree to guarantee we cover EVERY runnable command path (including hidden aliases & Cobra built-ins).
	probeApp := newCLIApp(strings.NewReader(""), io.Discard, io.Discard)
	root := probeApp.newRootCommand()
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()

	// Sample invocation arguments for commands requiring positional arguments so Cobra reaches dispatch
	// (rather than stopping at cobra.ExactArgs).
	sampleArgs := map[string][]string{
		"admin backup":                {"--out-file", filepath.Join(canonicalTempDir(t), "backup.bvd")},
		"admin restore":               {"--from-file", filepath.Join(canonicalTempDir(t), "backup.bvd")},
		"agent":                       {"--config", filepath.Join(canonicalTempDir(t), "agent.yaml")},
		"auth enroll":                 {"--from-file", filepath.Join(canonicalTempDir(t), "enroll.json")},
		"auth login":                  {"--universal", "--save-profile", "p1"},
		"auth profile remove":         {"work"},
		"auth profile set":            {"work"},
		"auth profile use":            {"work"},
		"auth vault set":              {"file"},
		"env create":                  {"demo", "prod"},
		"env delete":                  {"demo", "prod"},
		"env list":                    {"demo"},
		"export":                      {"--project", "demo", "--env", "prod"},
		"folder create":               {"/db", "--project", "demo", "--env", "prod"},
		"folder delete":               {"/db", "--project", "demo", "--env", "prod"},
		"folder ensure":               {"/db", "--project", "demo", "--env", "prod"},
		"folder list":                 {"--project", "demo", "--env", "prod"},
		"identity apply":              {"-f", filepath.Join(canonicalTempDir(t), "id.yaml")},
		"identity create":             {"bot"},
		"identity create-github-oidc": {"bot"},
		"identity delete":             {"bot"},
		"identity get":                {"bot"},
		"identity oidc set":           {"bot"},
		"identity oidc test":          {"bot"},
		"identity policy check":       {"bot", "--action", "list", "--project", "demo", "--env", "prod", "--path", "/"},
		"identity policy set":         {"bot"},
		"identity provision":          {"bot", "--save-profile", "bot-prof"},
		"identity revoke-tokens":      {"bot"},
		"identity secret create":      {"bot", "--save-profile", "bot-prof"},
		"identity secret revoke":      {"bot", "sec_1"},
		"identity snippet":            {"bot"},
		"identity update":             {"bot"},
		"project create":              {"demo"},
		"project delete":              {"demo"},
		"project get":                 {"demo"},
		"project update":              {"demo"},
		"run":                         {"--project", "demo", "--env", "prod", "--", "/bin/true"},
		"secret delete":               {"API_KEY", "--project", "demo", "--env", "prod"},
		"secret get":                  {"API_KEY", "--project", "demo", "--env", "prod"},
		"secret list":                 {"--project", "demo", "--env", "prod"},
		"secret rollback":             {"API_KEY", "--project", "demo", "--env", "prod", "--to", "1"},
		"secret set":                  {"API_KEY", "--project", "demo", "--env", "prod", "--stdin"},
		"secret versions":             {"API_KEY", "--project", "demo", "--env", "prod"},
		"serve":                       {"--config", filepath.Join(canonicalTempDir(t), "boveda.yaml")},
	}

	defaultAllowedOffline := map[string]bool{
		"version":         true,
		"describe":        true,
		"doctor security": true,
		"help":            true,
	}
	defaultAllowedRemote := map[string]bool{
		"auth whoami":           true,
		"whoami":                true,
		"folder list":           true,
		"secret list":           true,
		"secret versions":       true,
		"identity policy check": true,
		"identity oidc test":    true,
	}

	var discovered []string
	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, sub := range cmd.Commands() {
			if sub.Runnable() {
				path := commandRelativePath(sub)
				discovered = append(discovered, path)
			}
			walk(sub)
		}
	}
	walk(root)
	// Also explicitly exercise Cobra subcommand aliases.
	discovered = append(discovered, "auth profile rm", "auth profile delete")
	require.GreaterOrEqual(t, len(discovered), 60)

	activationModes := []struct {
		name    string
		envVal  string
		flagPos string // "before", "after", "none"
	}{
		{"flag_before", "", "before"},
		{"flag_after", "", "after"},
		{"env_1", "1", "none"},
		{"env_true", "true", "none"},
	}

	for _, cmdPath := range discovered {
		if strings.HasPrefix(cmdPath, "__complete") {
			// Cobra intercepts __complete internally before normal command dispatch.
			continue
		}
		for _, mode := range activationModes {
			t.Run(cmdPath+"/"+mode.name, func(t *testing.T) {
				t.Setenv(envBovedaAgentSafe, mode.envVal)
				requestCount.Store(0)

				cmdTokens := strings.Fields(cmdPath)
				extra := sampleArgs[cmdPath]
				if cmdPath == "auth profile rm" || cmdPath == "auth profile delete" {
					extra = sampleArgs["auth profile remove"]
				}

				var fullArgs []string
				if mode.flagPos == "before" {
					fullArgs = append(fullArgs, "--agent-safe")
				}
				fullArgs = append(fullArgs, "--url", counterServer.URL, "--token-file", tokenFile)
				fullArgs = append(fullArgs, cmdTokens...)
				if mode.flagPos == "after" && cmdPath != "run" {
					fullArgs = append(fullArgs, "--agent-safe")
				}
				fullArgs = append(fullArgs, extra...)
				if mode.flagPos == "after" && cmdPath == "run" {
					// Insert --agent-safe before `--` separator on `run`.
					dashIdx := -1
					for i, tok := range fullArgs {
						if tok == "--" {
							dashIdx = i
							break
						}
					}
					require.NotEqual(t, -1, dashIdx)
					fullArgs = append(fullArgs[:dashIdx], append([]string{"--agent-safe"}, fullArgs[dashIdx:]...)...)
				}

				code, _, stderr := runAgentSafeCLI(t, "", missingPolicy, time.Time{}, fullArgs...)

				switch {
				case defaultAllowedOffline[cmdPath]:
					assert.Equal(t, int32(0), requestCount.Load(), "offline default-allowed command %q must make 0 HTTP requests", cmdPath)
					if cmdPath != "doctor security" {
						assert.Equal(t, exitCodeOK, code, "command %q stderr=%s", cmdPath, stderr)
					}
				case defaultAllowedRemote[cmdPath]:
					// Reaches counterServer (returns HTTP 418 -> exitCodeFailure sanitized), proving dispatch allowed it.
					assert.GreaterOrEqual(t, requestCount.Load(), int32(1), "remote default-allowed command %q should reach server", cmdPath)
					assert.NotEqual(t, exitCodeAuth, code, "command %q should not be denied by agent-safe gate: stderr=%s", cmdPath, stderr)
				default:
					// Every other command MUST be denied with exit 3 and ZERO HTTP requests!
					assert.Equal(t, exitCodeAuth, code, "command %q must be denied (stderr=%s)", cmdPath, stderr)
					assert.Equal(t, int32(0), requestCount.Load(), "blocked command %q must make ZERO HTTP requests", cmdPath)
				}
			})
		}
	}
}

func TestAgentSafePreAuthRejectionsAndSentinelNonLeakage(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", canonicalTempDir(t))
	isolateVaultEnv(t)

	sentinel := "SUPER_SECRET_SENTINEL_987654321"
	var requestCount atomic.Int32
	errorServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestCount.Add(1)
		switch request.URL.Path {
		case "/v1/auth/whoami":
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprintf(writer, `{"error":"server exploded with %s","code":"internal"}`, sentinel)
		default:
			http.Redirect(writer, request, "https://evil.example.com/steal", http.StatusFound)
		}
	}))
	t.Cleanup(errorServer.Close)

	tokenFile := writeTestTokenFile(t, "bvd_tok_safe")
	missingPolicy := &agentSafeFSConfig{
		policyPath: filepath.Join(canonicalTempDir(t), "missing.json"),
	}

	preAuthCases := []struct {
		name         string
		env          map[string]string
		args         []string
		expectedCode int
		expectedTag  string
	}{
		{
			name:         "inline_secret_value_on_dry_run",
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "--token-file", tokenFile, "secret", "set", "K", "--project", "p", "--env", "e", "--dry-run", "--value", sentinel},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonInlineSecretDenied,
		},
		{
			name:         "literal_token_flag",
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "--token", sentinel, "auth", "whoami"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonLiteralTokenDenied,
		},
		{
			name:         "literal_token_env",
			env:          map[string]string{envBovedaToken: sentinel},
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "version"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonLiteralTokenDenied,
		},
		{
			name:         "client_secret_env",
			env:          map[string]string{envBovedaClientSecret: sentinel},
			args:         []string{"--agent-safe", "--json", "version"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonInlineSecretDenied,
		},
		{
			name:         "oidc_jwt_env",
			env:          map[string]string{envBovedaOIDCJWT: sentinel},
			args:         []string{"--agent-safe", "--json", "version"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonLiteralTokenDenied,
		},
		{
			name:         "vault_passphrase_env",
			env:          map[string]string{envBovedaVaultPassphrase: sentinel},
			args:         []string{"--agent-safe", "--json", "version"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonInlineSecretDenied,
		},
		{
			name:         "reveal_on_secret_list",
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "--token-file", tokenFile, "secret", "list", "--project", "p", "--env", "e", "--reveal"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonForbiddenFlag,
		},
		{
			name:         "include_values_on_secret_versions",
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "--token-file", tokenFile, "secret", "versions", "K", "--project", "p", "--env", "e", "--include-values"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonForbiddenFlag,
		},
		{
			name:         "qr_on_provision",
			args:         []string{"--agent-safe", "--url", errorServer.URL, "--token-file", tokenFile, "identity", "provision", "dev", "--qr"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonForbiddenFlag,
		},
		{
			name:         "stdout_on_login",
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "auth", "login", "--universal", "--stdout"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonForbiddenFlag,
		},
		{
			name:         "raw_on_login",
			args:         []string{"--agent-safe", "--url", errorServer.URL, "auth", "login", "--universal", "--raw"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonForbiddenFlag,
		},
		{
			name:         "debug_logging",
			args:         []string{"--agent-safe", "--json", "--log-level", "debug", "version"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonDebugLoggingDenied,
		},
		{
			name:         "unsafe_env_names_on_run",
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "--token-file", tokenFile, "run", "--project", "p", "--env", "e", "--allow-unsafe-env-names", "--", "/bin/true"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonForbiddenFlag,
		},
		{
			name:         "recursive_on_run",
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "--token-file", tokenFile, "run", "--project", "p", "--env", "e", "--recursive", "--", "/bin/true"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonForbiddenFlag,
		},
		{
			name:         "inherit_env_false_explicit_on_run",
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "--token-file", tokenFile, "run", "--project", "p", "--env", "e", "--no-inherit-env=false", "--", "/bin/true"},
			expectedCode: exitCodeAuth,
			expectedTag:  reasonForbiddenFlag,
		},
		{
			name:         "conflicting_plan_flags",
			args:         []string{"--agent-safe", "--json", "--url", errorServer.URL, "--token-file", tokenFile, "secret", "set", "K", "--project", "p", "--env", "e", "--stdin", "--dry-run", "--approve-plan", "pln_1"},
			expectedCode: exitCodeUsage,
			expectedTag:  reasonConflictingFlags,
		},
		{
			name:         "conflicting_doctor_flags",
			args:         []string{"--agent-safe", "--json", "doctor", "security", "--expected-listener", "admin"},
			expectedCode: exitCodeUsage,
			expectedTag:  reasonConflictingFlags,
		},
		{
			name:         "unknown_flag_with_sentinel",
			args:         []string{"--agent-safe", "--json", "--" + sentinel + "=" + sentinel, "version"},
			expectedCode: exitCodeUsage,
			expectedTag:  reasonParseError,
		},
		{
			name:         "bad_int_flag_with_sentinel",
			args:         []string{"--agent-safe", "--json", "secret", "rollback", "K", "--project", "p", "--env", "e", "--to=" + sentinel, "--dry-run"},
			expectedCode: exitCodeUsage,
			expectedTag:  reasonParseError,
		},
		{
			name:         "unknown_subcommand_with_sentinel",
			args:         []string{"--agent-safe", "--json", sentinel},
			expectedCode: exitCodeUsage,
			expectedTag:  reasonParseError,
		},
		{
			name:         "url_with_embedded_secret",
			args:         []string{"--agent-safe", "--json", "--url", "https://user:" + sentinel + "@boveda.example.com", "--token-file", tokenFile, "auth", "whoami"},
			expectedCode: exitCodeUsage,
			expectedTag:  reasonInvalidServerURL,
		},
	}

	for _, tc := range preAuthCases {
		t.Run(tc.name, func(t *testing.T) {
			requestCount.Store(0)
			for key, val := range tc.env {
				t.Setenv(key, val)
			}
			code, stdout, stderr := runAgentSafeCLI(t, "", missingPolicy, time.Time{}, tc.args...)
			assert.Equal(t, tc.expectedCode, code, "stdout=%s stderr=%s", stdout, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, tc.expectedTag)
			assert.NotContains(t, stderr, sentinel)
			assert.NotContains(t, stdout, sentinel)
			assert.Equal(t, int32(0), requestCount.Load(), "pre-auth rejection must make 0 HTTP requests")
		})
	}

	// Server error body containing sentinel must NEVER leak on stderr or stdout!
	t.Run("server_error_body_sentinel_sanitized", func(t *testing.T) {
		requestCount.Store(0)
		code, stdout, stderr := runAgentSafeCLI(t, "", missingPolicy, time.Time{},
			"--agent-safe", "--json", "--url", errorServer.URL, "--token-file", tokenFile, "auth", "whoami",
		)
		assert.Equal(t, exitCodeFailure, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, reasonRemoteError)
		assert.NotContains(t, stderr, sentinel)
	})

	// HTTP redirect from server must be blocked fail-closed!
	t.Run("http_redirect_blocked", func(t *testing.T) {
		var redirectTargetHits atomic.Int32
		redirectTarget := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			redirectTargetHits.Add(1)
			writer.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(redirectTarget.Close)

		redirectingServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			http.Redirect(writer, request, redirectTarget.URL+request.URL.Path, http.StatusTemporaryRedirect)
		}))
		t.Cleanup(redirectingServer.Close)

		code, stdout, stderr := runAgentSafeCLI(t, "", missingPolicy, time.Time{},
			"--agent-safe", "--json", "--url", redirectingServer.URL, "--token-file", tokenFile, "auth", "whoami",
		)
		assert.Equal(t, exitCodeAuth, code, "stderr=%s", stderr)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, reasonRedirectDenied)
		assert.Equal(t, int32(0), redirectTargetHits.Load())
	})
}

func TestAgentSafeDefaultAllowedOperationsEndToEnd(t *testing.T) {
	harness := newTestHarness(t)
	tokenFile := writeTestTokenFile(t, harness.bootstrapToken)
	missingPolicy := &agentSafeFSConfig{
		policyPath: filepath.Join(canonicalTempDir(t), "missing-policy.json"),
	}

	harness.mustAdmin("", "project", "create", "demo", "--env", "prod")
	harness.mustAdmin("", "folder", "create", "/db", "--project", "demo", "--env", "prod")
	harness.mustAdmin("secret-v1", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--stdin")
	harness.mustAdmin("secret-v2", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--stdin")
	harness.mustAdmin("", "identity", "create", "bot-ro", "--allow", "demo:prod:/db/**=list,read")

	secretFile := filepath.Join(canonicalTempDir(t), "candidate.secret")
	require.NoError(t, os.WriteFile(secretFile, []byte("candidate-v3-secret"), 0o600))

	manifest := "id: bot-ro\nname: bot-ro\nauth_type: universal\nnetwork_scope: private_only\npolicies:\n  - effect: allow\n    projects: [demo]\n    environments: [prod]\n    paths: [/db]\n    actions: [list]\n"

	cases := []struct {
		name  string
		stdin string
		args  []string
	}{
		{"version", "", []string{"version", "--json"}},
		{"describe", "", []string{"describe", "--json"}},
		{"doctor_security_offline", "", []string{"doctor", "security", "--json"}},
		{"auth_whoami", "", []string{"auth", "whoami", "--json"}},
		{"whoami_alias", "", []string{"whoami", "--json"}},
		{"folder_list", "", []string{"folder", "list", "--project", "demo", "--env", "prod", "--json"}},
		{"secret_list_metadata", "", []string{"secret", "list", "--project", "demo", "--env", "prod", "--path", "/db", "--json"}},
		{"secret_versions_metadata", "", []string{"secret", "versions", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--json"}},
		{"policy_check", "", []string{"identity", "policy", "check", "bot-ro", "--action", "list", "--project", "demo", "--env", "prod", "--path", "/db/DB_PASS", "--json"}},
		{"preview_identity_apply", manifest, []string{"identity", "apply", "-f", "-", "--dry-run", "--json"}},
		{"preview_secret_set_file", "", []string{"secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--dry-run", "--json"}},
		{"preview_secret_set_stdin", "stdin-candidate", []string{"secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--stdin", "--dry-run", "--json"}},
		{"preview_secret_delete", "", []string{"secret", "delete", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--dry-run", "--json"}},
		{"preview_secret_rollback", "", []string{"secret", "rollback", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--to", "1", "--dry-run", "--json"}},
		{"preview_project_delete", "", []string{"project", "delete", "demo", "--dry-run", "--json"}},
		{"preview_env_delete", "", []string{"env", "delete", "demo", "prod", "--dry-run", "--json"}},
		{"preview_folder_delete", "", []string{"folder", "delete", "/db", "--project", "demo", "--env", "prod", "--dry-run", "--json"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fullArgs := append([]string{"--agent-safe", "--url", harness.adminURL, "--token-file", tokenFile}, tc.args...)
			code, stdout, stderr := runAgentSafeCLI(t, tc.stdin, missingPolicy, time.Time{}, fullArgs...)
			if tc.name == "doctor_security_offline" {
				// doctor security may return 0 or 1 depending on host config checks, but must NEVER be denied (3) and must emit valid JSON report.
				assert.NotEqual(t, exitCodeAuth, code, "stderr=%s", stderr)
				assert.Contains(t, stdout, `"schema_version"`)
				assert.Empty(t, stderr)
				return
			}
			require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", stdout, stderr)
			assert.NotContains(t, stdout, "secret-v1")
			assert.NotContains(t, stdout, "secret-v2")
			assert.NotContains(t, stdout, "candidate-v3-secret")
		})
	}
}

func TestAgentSafePolicySchemaValidation(t *testing.T) {
	// Committed example policy must validate cleanly!
	examplePath := filepath.Join("..", "..", "..", "docs", "examples", "agent-safe-policy.example.json")
	rawExample, err := os.ReadFile(examplePath)
	require.NoError(t, err)
	parsedExample, err := decodeAndValidateAgentSafePolicy(rawExample)
	require.NoError(t, err)
	assert.Equal(t, agentSafePolicySchemaVersion, parsedExample.SchemaVersion)
	assert.Len(t, parsedExample.Exceptions, 5)

	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)

	invalidCases := []struct {
		name string
		raw  string
	}{
		{"wrong_schema_version", `{"schema_version":2,"exceptions":[]}`},
		{"unknown_field", `{"schema_version":1,"unknown_key":true,"exceptions":[]}`},
		{"trailing_json", `{"schema_version":1,"exceptions":[]}{}`},
		{"missing_expires_at", `{"schema_version":1,"exceptions":[{"server":"https://b.test","listener":"admin","identity":"admin","operation":"secret.put","target":"p/e/K","plan":{"plan_id":"pln_1"}}]}`},
		{"forbidden_destructive_op", fmt.Sprintf(`{"schema_version":1,"exceptions":[{"server":"https://b.test","listener":"admin","identity":"admin","operation":"secret.delete","target":"p/e/K","expires_at":"%s","plan":{"plan_id":"pln_1"}}]}`, future)},
		{"forbidden_export_op", fmt.Sprintf(`{"schema_version":1,"exceptions":[{"server":"https://b.test","listener":"workload","identity":"bot","operation":"export","target":"p/e/","expires_at":"%s"}]}`, future)},
		{"shell_wrapper_in_run", fmt.Sprintf(`{"schema_version":1,"exceptions":[{"server":"https://b.test","listener":"workload","identity":"bot","operation":"run","target":"p/e/","expires_at":"%s","run":{"executable":"/bin/bash","sha256":"%s","working_dir":"/opt/app","project":"p","env":"e","path":"/"}}]}`, future, strings.Repeat("a", 64))},
		{"relative_executable_in_run", fmt.Sprintf(`{"schema_version":1,"exceptions":[{"server":"https://b.test","listener":"workload","identity":"bot","operation":"run","target":"p/e/","expires_at":"%s","run":{"executable":"./consumer","sha256":"%s","working_dir":"/opt/app","project":"p","env":"e","path":"/"}}]}`, future, strings.Repeat("a", 64))},
		{"short_sha256_in_run", fmt.Sprintf(`{"schema_version":1,"exceptions":[{"server":"https://b.test","listener":"workload","identity":"bot","operation":"run","target":"p/e/","expires_at":"%s","run":{"executable":"/usr/local/bin/app","sha256":"deadbeef","working_dir":"/opt/app","project":"p","env":"e","path":"/"}}]}`, future)},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeAndValidateAgentSafePolicy([]byte(tc.raw))
			require.Error(t, err)
		})
	}
}

func TestAgentSafeProtectedIssuanceEndToEnd(t *testing.T) {
	harness := newTestHarness(t)
	tokenFile := writeTestTokenFile(t, harness.bootstrapToken)
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	future := now.Add(30 * time.Minute)
	past := now.Add(-5 * time.Minute)

	policyRoot := canonicalTempDir(t)
	privateOutDir := filepath.Join(canonicalTempDir(t), "private-creds")
	require.NoError(t, os.MkdirAll(privateOutDir, 0o700))
	require.NoError(t, os.Chmod(privateOutDir, 0o700))

	harness.mustAdmin("", "project", "create", "demo", "--env", "prod")
	harness.mustAdmin("", "identity", "create", "target-bot", "--network", "any", "--allow", "demo:prod:/=list")

	// Also prepare an existing vaulted profile for `auth login` universal auth test.
	mintOut := harness.mustAdmin("", "--json", "identity", "secret", "create", "target-bot", "--stdout")
	var minted client.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal([]byte(mintOut), &minted))
	code, _, stderr := harness.run("", "auth", "profile", "set", "bot-auth",
		"--url", harness.workloadURL, "--client-id", minted.ClientID, "--client-secret", minted.ClientSecret, "--json")
	require.Equal(t, exitCodeOK, code, stderr)

	provisionFile := filepath.Join(privateOutDir, "dev-agent.json")
	loginFile := filepath.Join(privateOutDir, "session.tok")

	_, fsCfg := writeTestAgentSafePolicy(t, policyRoot, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				ID:        "prov-ok",
				Server:    harness.adminURL,
				Listener:  client.ListenerAdmin,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpIdentityProvision,
				Target:    "identity/dev-agent",
				ExpiresAt: &future,
				Issuance: &agentSafeIssuanceRule{
					DestinationKind: string(credentialDestinationFile),
					OutFile:         provisionFile,
					Provision: &agentSafeProvisionRule{
						Name:              "dev-agent",
						ID:                "dev-agent",
						SecretDescription: "device enrollment",
						SecretTTL:         "24h",
						AgentAccess:       client.AgentAccessMetadata,
						Network:           client.NetworkScopePrivateOnly,
						TokenTTLSeconds:   model.AgentMaxTokenTTLSeconds,
						MaxTTLSeconds:     model.AgentMaxLifetimeSeconds,
						Allow:             []string{"demo:prod:/=list"},
					},
				},
			},
			{
				ID:        "mint-ok",
				Server:    harness.adminURL,
				Listener:  client.ListenerAdmin,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpIdentitySecretCreate,
				Target:    "identity/target-bot",
				ExpiresAt: &future,
				Issuance: &agentSafeIssuanceRule{
					DestinationKind: string(credentialDestinationProfile),
					SaveProfile:     "minted-bot-profile",
					IdentitySecretCreate: &agentSafeSecretCreateRule{
						Description: "agent rotation",
						ExpiresIn:   "24h",
					},
				},
			},
			{
				ID:        "login-ok",
				Server:    harness.workloadURL,
				Listener:  client.ListenerWorkload,
				Identity:  "target-bot",
				Operation: agentSafeOpAuthLogin,
				Target:    "identity/target-bot",
				ExpiresAt: &future,
				Issuance: &agentSafeIssuanceRule{
					DestinationKind: string(credentialDestinationFile),
					OutFileDir:      privateOutDir,
					AuthLogin: &agentSafeLoginRule{
						AuthMethod: "universal",
						ClientID:   "target-bot",
					},
				},
			},
			{
				ID:        "mint-expired",
				Server:    harness.adminURL,
				Listener:  client.ListenerAdmin,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpIdentitySecretCreate,
				Target:    "identity/target-bot",
				ExpiresAt: &past,
				Issuance: &agentSafeIssuanceRule{
					DestinationKind: string(credentialDestinationProfile),
					SaveProfile:     "expired-profile",
					IdentitySecretCreate: &agentSafeSecretCreateRule{
						Description: "expired",
					},
				},
			},
		},
	})

	// 1. Provision: mismatched param (--admin=true) fails closed before creating identity!
	code, _, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"identity", "provision", "dev-agent", "--id", "dev-agent", "--agent", "--admin",
		"--secret-ttl", "24h", "--allow", "demo:prod:/=list", "--out-file", provisionFile,
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonParamsMismatch)
	_, statErr := os.Stat(provisionFile)
	assert.True(t, os.IsNotExist(statErr))

	// 2. Provision: exact match succeeds, writes 0600 file, prints metadata receipt ONLY!
	code, stdout, stderr := runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"identity", "provision", "dev-agent", "--id", "dev-agent", "--agent",
		"--secret-ttl", "24h", "--allow", "demo:prod:/=list", "--out-file", provisionFile,
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Empty(t, stderr)
	var provReceipt credentialReceipt
	require.NoError(t, json.Unmarshal([]byte(stdout), &provReceipt))
	assert.True(t, provReceipt.CredentialSaved)
	assert.Equal(t, credentialDestinationFile, provReceipt.DestinationKind)
	assert.Equal(t, provisionFile, provReceipt.Path)

	rawProvFile, err := os.ReadFile(provisionFile)
	require.NoError(t, err)
	var provPayload enrollmentPayload
	require.NoError(t, json.Unmarshal(rawProvFile, &provPayload))
	assert.NotEmpty(t, provPayload.ClientSecret)
	assert.NotContains(t, stdout, provPayload.ClientSecret)

	// 3. Provision repeat to existing file fails closed (no overwrite!).
	code, _, _ = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"identity", "provision", "dev-agent", "--id", "dev-agent", "--agent",
		"--secret-ttl", "24h", "--allow", "demo:prod:/=list", "--out-file", provisionFile,
	)
	assert.NotEqual(t, exitCodeOK, code)

	// 4. identity secret create: expired exception denied with agent_safe_policy_expired!
	code, _, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"identity", "secret", "create", "target-bot", "--description", "expired", "--save-profile", "expired-profile",
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonPolicyExpired)

	// 5. identity secret create: wrong profile destination denied!
	code, _, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"identity", "secret", "create", "target-bot", "--description", "agent rotation", "--expires-in", "24h", "--save-profile", "wrong-profile",
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonParamsMismatch)

	// 6. identity secret create: exact match succeeds!
	code, stdout, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"identity", "secret", "create", "target-bot", "--description", "agent rotation", "--expires-in", "24h", "--save-profile", "minted-bot-profile",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.NotContains(t, stdout, "bvd_cs_")
	var mintReceipt credentialReceipt
	require.NoError(t, json.Unmarshal([]byte(stdout), &mintReceipt))
	assert.Equal(t, "minted-bot-profile", mintReceipt.Profile)

	// 7. auth login: wrong listener (admin instead of workload) denied!
	code, _, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--profile", "bot-auth", "--url", harness.adminURL,
		"auth", "login", "--universal", "--out-file", loginFile,
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonServerMismatch)

	// 8. auth login: exact match to workload listener + approved out_file_dir succeeds!
	code, stdout, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--profile", "bot-auth",
		"auth", "login", "--universal", "--out-file", loginFile,
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	tokBytes, err := os.ReadFile(loginFile)
	require.NoError(t, err)
	assert.NotEmpty(t, strings.TrimSpace(string(tokBytes)))
	assert.NotContains(t, stdout, strings.TrimSpace(string(tokBytes)))
}

func TestAgentSafeApprovedPlansEndToEnd(t *testing.T) {
	harness := newTestHarness(t)
	tokenFile := writeTestTokenFile(t, harness.bootstrapToken)
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	future := now.Add(30 * time.Minute)
	policyRoot := canonicalTempDir(t)
	missingDir := canonicalTempDir(t)
	require.NoError(t, os.Chmod(missingDir, 0o755))
	missingPolicy := &agentSafeFSConfig{
		policyPath:             filepath.Join(missingDir, "missing.json"),
		allowCurrentUserWithin: missingDir,
	}

	harness.mustAdmin("", "project", "create", "demo", "--env", "prod")
	harness.mustAdmin("", "folder", "create", "/db", "--project", "demo", "--env", "prod")
	harness.mustAdmin("val-v1", "secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--stdin")

	// 1. Preview secret.put in agent-safe mode (no policy required!).
	secretFile := filepath.Join(canonicalTempDir(t), "v2.secret")
	require.NoError(t, os.WriteFile(secretFile, []byte("val-v2-plan"), 0o600))
	code, stdout, stderr := runAgentSafeCLI(t, "", missingPolicy, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--dry-run",
	)
	require.Equal(t, exitCodeOK, code, stderr)
	var putPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &putPreview))
	require.NotEmpty(t, putPreview.PlanID)

	// Caller-supplied --approve-plan ID without operator policy MUST fail!
	code, _, stderr = runAgentSafeCLI(t, "", missingPolicy, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--approve-plan", putPreview.PlanID,
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonPolicyMissing)

	// Operator policy with WRONG listener (workload instead of admin) MUST fail!
	_, wrongListenerCfg := writeTestAgentSafePolicy(t, policyRoot, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				Server:    harness.adminURL,
				Listener:  client.ListenerWorkload,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpSecretPut,
				Target:    "demo/prod/db/DB_PASS",
				ExpiresAt: &future,
				Plan:      &agentSafePlanRule{PlanID: putPreview.PlanID},
			},
		},
	})
	code, _, stderr = runAgentSafeCLI(t, "", wrongListenerCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--approve-plan", putPreview.PlanID,
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonListenerMismatch)

	// Operator policy with exact matching plan ID, server, listener, identity, target -> SUCCEEDS!
	_, putCfg := writeTestAgentSafePolicy(t, policyRoot, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				Server:    harness.adminURL,
				Listener:  client.ListenerAdmin,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpSecretPut,
				Target:    "demo/prod/db/DB_PASS",
				ExpiresAt: &future,
				Plan:      &agentSafePlanRule{PlanID: putPreview.PlanID},
			},
		},
	})
	code, stdout, stderr = runAgentSafeCLI(t, "", putCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--from-file", secretFile, "--approve-plan", putPreview.PlanID,
	)
	require.Equal(t, exitCodeOK, code, stderr)
	assert.Contains(t, stdout, `"status": "applied"`)

	// 2. Preview & approve secret.rollback!
	code, stdout, stderr = runAgentSafeCLI(t, "", missingPolicy, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "rollback", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--to", "1", "--dry-run",
	)
	require.Equal(t, exitCodeOK, code, stderr)
	var rollbackPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &rollbackPreview))

	_, rollbackCfg := writeTestAgentSafePolicy(t, policyRoot, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				Server:    harness.adminURL,
				Listener:  client.ListenerAdmin,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpSecretRollback,
				Target:    "demo/prod/db/DB_PASS",
				ExpiresAt: &future,
				Plan:      &agentSafePlanRule{PlanID: rollbackPreview.PlanID},
			},
		},
	})
	code, stdout, stderr = runAgentSafeCLI(t, "", rollbackCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "rollback", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--to", "1", "--approve-plan", rollbackPreview.PlanID,
	)
	require.Equal(t, exitCodeOK, code, stderr)
	assert.Contains(t, stdout, `"status": "applied"`)

	// 3. Preview & approve identity.apply!
	manifest := "id: planned-bot\nname: planned-bot\nauth_type: universal\nnetwork_scope: private_only\npolicies:\n  - effect: allow\n    projects: [demo]\n    environments: [prod]\n    paths: [/db]\n    actions: [list]\n"
	code, stdout, stderr = runAgentSafeCLI(t, manifest, missingPolicy, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"identity", "apply", "-f", "-", "--dry-run",
	)
	require.Equal(t, exitCodeOK, code, stderr)
	var idPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &idPreview))

	_, idCfg := writeTestAgentSafePolicy(t, policyRoot, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				Server:    harness.adminURL,
				Listener:  client.ListenerAdmin,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpIdentityApply,
				Target:    "identity/planned-bot",
				ExpiresAt: &future,
				Plan:      &agentSafePlanRule{PlanID: idPreview.PlanID},
			},
		},
	})
	code, stdout, stderr = runAgentSafeCLI(t, manifest, idCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"identity", "apply", "-f", "-", "--approve-plan", idPreview.PlanID,
	)
	require.Equal(t, exitCodeOK, code, stderr)
	assert.Contains(t, stdout, `"status": "applied"`)

	// 4. Destructive deletes (--approve-plan on secret delete / project delete / env delete / folder delete) ALWAYS denied!
	code, stdout, stderr = runAgentSafeCLI(t, "", missingPolicy, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "delete", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--dry-run",
	)
	require.Equal(t, exitCodeOK, code, stderr)
	var delPreview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &delPreview))

	code, _, stderr = runAgentSafeCLI(t, "", putCfg, now,
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "delete", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--approve-plan", delPreview.PlanID,
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonDestructiveDenied)
}

func TestAgentSafePinnedRunConsumerEndToEnd(t *testing.T) {
	harness := newTestHarness(t)
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	future := now.Add(30 * time.Minute)

	// Wrap workload server to count ListSecrets calls and verify tampered binary makes ZERO secret fetches!
	var listSecretsCalls atomic.Int32
	wrappedWorkload := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasPrefix(request.URL.Path, "/v1/projects/") && strings.HasSuffix(request.URL.Path, "/secrets") {
			listSecretsCalls.Add(1)
		}
		targetURL := harness.workloadURL + request.URL.RequestURI()
		proxyReq, err := http.NewRequestWithContext(request.Context(), request.Method, targetURL, request.Body)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		proxyReq.Header = request.Header.Clone()
		resp, err := http.DefaultClient.Do(proxyReq)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for key, values := range resp.Header {
			for _, value := range values {
				writer.Header().Add(key, value)
			}
		}
		writer.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(writer, resp.Body)
	}))
	t.Cleanup(wrappedWorkload.Close)

	// Setup project, secrets, and a workload identity.
	harness.mustAdmin("", "project", "create", "app", "--env", "prod")
	harness.mustAdmin("", "folder", "create", "/deploy", "--project", "app", "--env", "prod")
	sentinelSecret := "TOP_SECRET_API_KEY_424242"
	recordFile := filepath.Join(canonicalTempDir(t), "observed.json")
	harness.mustAdmin(sentinelSecret, "secret", "set", "API_KEY", "--project", "app", "--env", "prod", "--path", "/deploy", "--stdin")
	harness.mustAdmin(recordFile, "secret", "set", "RECORD_PATH", "--project", "app", "--env", "prod", "--path", "/deploy", "--stdin")

	harness.mustAdmin("", "identity", "create", "runner-bot", "--network", "any", "--allow", "app:prod:/deploy/**=list,read")
	mintOut := harness.mustAdmin("", "--json", "identity", "secret", "create", "runner-bot", "--stdout")
	var minted client.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal([]byte(mintOut), &minted))
	loginOut := harness.mustAdmin("", "--json", "--url", harness.workloadURL, "auth", "login", "--universal",
		"--client-id", minted.ClientID, "--client-secret", minted.ClientSecret, "--stdout")
	var tokResp client.TokenResponse
	require.NoError(t, json.Unmarshal([]byte(loginOut), &tokResp))
	tokenFile := writeTestTokenFile(t, tokResp.AccessToken)

	// Build synthetic consumer binary and trusted working directory under rootBoundary.
	rootDir := canonicalTempDir(t)
	binPath, binSHA := buildSyntheticConsumerBinary(t, rootDir)
	workDir := filepath.Join(rootDir, "workdir")
	require.NoError(t, os.MkdirAll(workDir, 0o755))
	require.NoError(t, os.Chmod(workDir, 0o755))

	_, fsCfg := writeTestAgentSafePolicy(t, rootDir, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				ID:        "run-ok",
				Server:    wrappedWorkload.URL,
				Listener:  client.ListenerWorkload,
				Identity:  "runner-bot",
				Operation: agentSafeOpRun,
				Target:    "app/prod/deploy",
				ExpiresAt: &future,
				Run: &agentSafeRunRule{
					Executable: binPath,
					SHA256:     binSHA,
					Args:       []string{"--mode", "apply"},
					WorkingDir: workDir,
					Project:    "app",
					Env:        "prod",
					Path:       "/deploy",
				},
			},
		},
	})

	origWD, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	require.NoError(t, os.Chdir(workDir))

	// Set a parent env canary that MUST NOT be inherited by the child!
	t.Setenv("PARENT_INHERITED_CANARY", "MUST_NOT_LEAK_INTO_CHILD")

	// 1. Exact matching run succeeds, suppresses ALL child stdout/stderr, and isolates env!
	listSecretsCalls.Store(0)
	code, stdout, stderr := runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", wrappedWorkload.URL, "--token-file", tokenFile,
		"run", "--project", "app", "--env", "prod", "--path", "/deploy", "--", binPath, "--mode", "apply",
	)
	require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", stdout, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, int32(1), listSecretsCalls.Load())
	assert.NotContains(t, stdout, sentinelSecret)
	assert.NotContains(t, stdout, "CHILD_STDOUT_SENTINEL_LEAK_9999")
	assert.NotContains(t, stdout, "CHILD_STDERR_SENTINEL_LEAK_8888")
	assert.NotContains(t, stderr, "CHILD_STDERR_SENTINEL_LEAK_8888")
	assert.Contains(t, stdout, `"exit_code": 0`)

	// Verify child observed exact args, exact working dir, injected secrets, and ZERO inherited env!
	rawObserved, err := os.ReadFile(recordFile)
	require.NoError(t, err)
	var observed struct {
		Args []string          `json:"args"`
		Env  map[string]string `json:"env"`
		WD   string            `json:"wd"`
	}
	require.NoError(t, json.Unmarshal(rawObserved, &observed))
	assert.Equal(t, []string{"--mode", "apply"}, observed.Args)
	assert.Equal(t, sentinelSecret, observed.Env["API_KEY"])
	_, inherited := observed.Env["PARENT_INHERITED_CANARY"]
	assert.False(t, inherited, "parent environment must not be inherited in agent-safe run")

	// 2. Non-zero child exit code suppresses streams and reports sanitized status!
	harness.mustAdmin("7", "secret", "set", "EXIT_CODE", "--project", "app", "--env", "prod", "--path", "/deploy", "--stdin")
	code, stdout, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", wrappedWorkload.URL, "--token-file", tokenFile,
		"run", "--project", "app", "--env", "prod", "--path", "/deploy", "--", binPath, "--mode", "apply",
	)
	assert.Equal(t, 7, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, reasonChildFailed)
	assert.NotContains(t, stderr, sentinelSecret)
	assert.NotContains(t, stderr, "CHILD_STDOUT_SENTINEL_LEAK_9999")
	assert.NotContains(t, stderr, "CHILD_STDERR_SENTINEL_LEAK_8888")

	// 3. Wrong args -> DENIED with ZERO ListSecrets calls!
	listSecretsCalls.Store(0)
	code, _, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", wrappedWorkload.URL, "--token-file", tokenFile,
		"run", "--project", "app", "--env", "prod", "--path", "/deploy", "--", binPath, "--mode", "destroy",
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonParamsMismatch)
	assert.Equal(t, int32(0), listSecretsCalls.Load())

	// 4. Wrong working directory -> DENIED with ZERO ListSecrets calls!
	otherDir := filepath.Join(rootDir, "other-workdir")
	require.NoError(t, os.MkdirAll(otherDir, 0o755))
	require.NoError(t, os.Chdir(otherDir))
	listSecretsCalls.Store(0)
	code, _, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", wrappedWorkload.URL, "--token-file", tokenFile,
		"run", "--project", "app", "--env", "prod", "--path", "/deploy", "--", binPath, "--mode", "apply",
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonWorkingDirMismatch)
	assert.Equal(t, int32(0), listSecretsCalls.Load())
	require.NoError(t, os.Chdir(workDir))

	// 5. Changed binary (tampered after policy pinned SHA-256) -> DENIED BEFORE fetching secrets!
	listSecretsCalls.Store(0)
	f, err := os.OpenFile(binPath, os.O_APPEND|os.O_WRONLY, 0o755)
	require.NoError(t, err)
	_, err = f.Write([]byte("X"))
	require.NoError(t, err)
	require.NoError(t, f.Close())

	code, _, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", wrappedWorkload.URL, "--token-file", tokenFile,
		"run", "--project", "app", "--env", "prod", "--path", "/deploy", "--", binPath, "--mode", "apply",
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonExecutableHashMismatch)
	assert.Equal(t, int32(0), listSecretsCalls.Load(), "changed binary must be rejected BEFORE fetching secrets")

	// 6. Shebang script (#!) -> DENIED BEFORE fetching secrets even if its hash matches policy!
	shebangPath := filepath.Join(rootDir, "bin", "wrapper-script")
	shebangBody := []byte("#!/bin/sh\necho $API_KEY\n")
	require.NoError(t, os.WriteFile(shebangPath, shebangBody, 0o755))
	shebangSum := sha256.Sum256(shebangBody)
	_, shebangCfg := writeTestAgentSafePolicy(t, rootDir, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				Server:    wrappedWorkload.URL,
				Listener:  client.ListenerWorkload,
				Identity:  "runner-bot",
				Operation: agentSafeOpRun,
				Target:    "app/prod/deploy",
				ExpiresAt: &future,
				Run: &agentSafeRunRule{
					Executable: shebangPath,
					SHA256:     hex.EncodeToString(shebangSum[:]),
					WorkingDir: workDir,
					Project:    "app",
					Env:        "prod",
					Path:       "/deploy",
				},
			},
		},
	})
	listSecretsCalls.Store(0)
	code, _, stderr = runAgentSafeCLI(t, "", shebangCfg, now,
		"--agent-safe", "--json", "--url", wrappedWorkload.URL, "--token-file", tokenFile,
		"run", "--project", "app", "--env", "prod", "--path", "/deploy", "--", shebangPath,
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonShellWrapperDenied)
	assert.Equal(t, int32(0), listSecretsCalls.Load())
}

func TestAgentSafeDirectAPIDenialWithRestrictedIdentity(t *testing.T) {
	harness := newTestHarness(t)
	missingPolicy := &agentSafeFSConfig{
		policyPath: filepath.Join(canonicalTempDir(t), "missing.json"),
	}

	harness.mustAdmin("", "project", "create", "demo", "--env", "prod")
	harness.mustAdmin("top-secret-val", "secret", "set", "DB_KEY", "--project", "demo", "--env", "prod", "--stdin")

	// Create a #87 server-enforced restricted metadata-only agent identity.
	harness.mustAdmin("", "identity", "create", "restricted-meta", "--agent", "--allow", "demo:prod:/**=list,read")
	mintOut := harness.mustAdmin("", "--json", "identity", "secret", "create", "restricted-meta", "--stdout")
	var minted client.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal([]byte(mintOut), &minted))

	loginOut := harness.mustAdmin("", "--json", "--url", harness.adminURL, "auth", "login", "--universal",
		"--client-id", minted.ClientID, "--client-secret", minted.ClientSecret, "--stdout")
	var tokResp client.TokenResponse
	require.NoError(t, json.Unmarshal([]byte(loginOut), &tokResp))
	tokenFile := writeTestTokenFile(t, tokResp.AccessToken)

	// 1. Agent-safe ENABLED: metadata query succeeds, value read denied locally by CLI.
	code, stdout, stderr := runAgentSafeCLI(t, "", missingPolicy, time.Time{},
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "list", "--project", "demo", "--env", "prod",
	)
	require.Equal(t, exitCodeOK, code, stderr)
	assert.Contains(t, stdout, `"DB_KEY"`)
	assert.NotContains(t, stdout, "top-secret-val")

	code, _, stderr = runAgentSafeCLI(t, "", missingPolicy, time.Time{},
		"--agent-safe", "--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "get", "DB_KEY", "--project", "demo", "--env", "prod",
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonOperationDenied)

	// 2. Agent-safe DISABLED (normal mode): server #87 STILL denies secret get!
	t.Setenv(envBovedaAgentSafe, "0")
	code, stdout, stderr = runAgentSafeCLI(t, "", missingPolicy, time.Time{},
		"--json", "--url", harness.adminURL, "--token-file", tokenFile,
		"secret", "get", "DB_KEY", "--project", "demo", "--env", "prod",
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Empty(t, stdout)
	assert.NotContains(t, stderr, "top-secret-val")

	// 3. Direct HTTP/SDK API bypass (no CLI at all): server #87 STILL denies GetSecret with HTTP 403!
	directSDK, err := client.New(harness.adminURL, client.WithToken(tokResp.AccessToken))
	require.NoError(t, err)
	_, err = directSDK.GetSecret(context.Background(), "demo", "prod", "/", "DB_KEY", 0)
	require.Error(t, err)
	assert.True(t, client.IsForbidden(err), "expected HTTP 403 forbidden from restricted identity, got: %v", err)
}

func TestAgentSafeRunEmptyFolderNeverInheritsParentEnv(t *testing.T) {
	harness := newTestHarness(t)
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	future := now.Add(30 * time.Minute)

	harness.mustAdmin("", "project", "create", "app", "--env", "prod")
	harness.mustAdmin("", "folder", "create", "/empty", "--project", "app", "--env", "prod")
	harness.mustAdmin("", "identity", "create", "empty-runner", "--network", "any", "--allow", "app:prod:/empty/**=list,read")
	mintOut := harness.mustAdmin("", "--json", "identity", "secret", "create", "empty-runner", "--stdout")
	var minted client.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal([]byte(mintOut), &minted))
	loginOut := harness.mustAdmin("", "--json", "--url", harness.workloadURL, "auth", "login", "--universal",
		"--client-id", minted.ClientID, "--client-secret", minted.ClientSecret, "--stdout")
	var tokResp client.TokenResponse
	require.NoError(t, json.Unmarshal([]byte(loginOut), &tokResp))
	tokenFile := writeTestTokenFile(t, tokResp.AccessToken)

	rootDir := canonicalTempDir(t)
	binPath, binSHA := buildSyntheticConsumerBinary(t, rootDir)
	workDir := filepath.Join(rootDir, "wd")
	require.NoError(t, os.MkdirAll(workDir, 0o755))
	require.NoError(t, os.Chmod(workDir, 0o755))
	recordFile := filepath.Join(canonicalTempDir(t), "empty-folder-env.json")

	_, fsCfg := writeTestAgentSafePolicy(t, rootDir, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				ID:        "run-empty-folder",
				Server:    harness.workloadURL,
				Listener:  client.ListenerWorkload,
				Identity:  "empty-runner",
				Operation: agentSafeOpRun,
				Target:    "app/prod/empty",
				ExpiresAt: &future,
				Run: &agentSafeRunRule{
					Executable: binPath,
					SHA256:     binSHA,
					Args:       []string{"--record-file", recordFile},
					WorkingDir: workDir,
					Project:    "app",
					Env:        "prod",
					Path:       "/empty",
				},
			},
		},
	})

	origWD, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	require.NoError(t, os.Chdir(workDir))

	t.Setenv("PARENT_EMPTY_FOLDER_CANARY", "MUST_NEVER_LEAK")

	code, stdout, stderr := runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", harness.workloadURL, "--token-file", tokenFile,
		"run", "--project", "app", "--env", "prod", "--path", "/empty", "--", binPath, "--record-file", recordFile,
	)
	require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", stdout, stderr)

	rawObserved, err := os.ReadFile(recordFile)
	require.NoError(t, err)
	var observed struct {
		Env map[string]string `json:"env"`
	}
	require.NoError(t, json.Unmarshal(rawObserved, &observed))
	_, leaked := observed.Env["PARENT_EMPTY_FOLDER_CANARY"]
	assert.False(t, leaked, "empty secret folder must NEVER inherit parent environment (got env=%v)", observed.Env)
}

func TestAgentSafeMissingWhoAmIOrHealthEvidenceFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	future := now.Add(30 * time.Minute)
	tokenFile := writeTestTokenFile(t, "bvd_tok_mock")

	var unsafeHits atomic.Int32
	var whoamiPayload atomic.Value
	var healthPayload atomic.Value
	whoamiPayload.Store(`{}`)
	healthPayload.Store(`{}`)

	mockServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/auth/whoami":
			_, _ = io.WriteString(writer, whoamiPayload.Load().(string))
		case "/v1/healthz":
			_, _ = io.WriteString(writer, healthPayload.Load().(string))
		default:
			unsafeHits.Add(1)
			http.Error(writer, `{"error":"must not reach unsafe endpoint"}`, http.StatusTeapot)
		}
	}))
	t.Cleanup(mockServer.Close)

	rootDir := canonicalTempDir(t)
	binPath, binSHA := buildSyntheticConsumerBinary(t, rootDir)
	workDir := filepath.Join(rootDir, "wd")
	require.NoError(t, os.MkdirAll(workDir, 0o755))
	require.NoError(t, os.Chmod(workDir, 0o755))
	privateDir := filepath.Join(canonicalTempDir(t), "priv")
	require.NoError(t, os.MkdirAll(privateDir, 0o700))
	require.NoError(t, os.Chmod(privateDir, 0o700))

	_, fsCfg := writeTestAgentSafePolicy(t, rootDir, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				Server:    mockServer.URL,
				Listener:  client.ListenerAdmin,
				Identity:  "ops-admin",
				Operation: agentSafeOpSecretPut,
				Target:    "demo/prod/K",
				ExpiresAt: &future,
				Plan:      &agentSafePlanRule{PlanID: "pln_1"},
			},
			{
				Server:    mockServer.URL,
				Listener:  client.ListenerWorkload,
				Identity:  "bot",
				Operation: agentSafeOpRun,
				Target:    "demo/prod/",
				ExpiresAt: &future,
				Run: &agentSafeRunRule{
					Executable: binPath,
					SHA256:     binSHA,
					WorkingDir: workDir,
					Project:    "demo",
					Env:        "prod",
					Path:       "/",
				},
			},
			{
				Server:    mockServer.URL,
				Listener:  client.ListenerWorkload,
				Identity:  "bot",
				Operation: agentSafeOpAuthLogin,
				Target:    "identity/bot",
				ExpiresAt: &future,
				Issuance: &agentSafeIssuanceRule{
					DestinationKind: string(credentialDestinationFile),
					OutFile:         filepath.Join(privateDir, "tok"),
					AuthLogin: &agentSafeLoginRule{
						AuthMethod: "universal",
						ClientID:   "bot",
					},
				},
			},
		},
	})

	// 1. Empty WhoAmI ({}) must fail closed on approved plan with ZERO ApplyPlan calls!
	unsafeHits.Store(0)
	whoamiPayload.Store(`{}`)
	code, _, stderr := runAgentSafeCLI(t, "val", fsCfg, now,
		"--agent-safe", "--json", "--url", mockServer.URL, "--token-file", tokenFile,
		"secret", "set", "K", "--project", "demo", "--env", "prod", "--stdin", "--approve-plan", "pln_1",
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonActorMismatch)
	assert.Equal(t, int32(0), unsafeHits.Load())

	// 2. WhoAmI with identity but missing listener must fail closed!
	unsafeHits.Store(0)
	whoamiPayload.Store(`{"identity_id":"ops-admin"}`)
	code, _, stderr = runAgentSafeCLI(t, "val", fsCfg, now,
		"--agent-safe", "--json", "--url", mockServer.URL, "--token-file", tokenFile,
		"secret", "set", "K", "--project", "demo", "--env", "prod", "--stdin", "--approve-plan", "pln_1",
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonListenerMismatch)
	assert.Equal(t, int32(0), unsafeHits.Load())

	// 3. Empty WhoAmI ({}) must fail closed on pinned run BEFORE ListSecrets!
	origWD, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	require.NoError(t, os.Chdir(workDir))

	unsafeHits.Store(0)
	whoamiPayload.Store(`{}`)
	code, _, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", mockServer.URL, "--token-file", tokenFile,
		"run", "--project", "demo", "--env", "prod", "--", binPath,
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonActorMismatch)
	assert.Equal(t, int32(0), unsafeHits.Load())

	// 4. Empty Health ({}) must fail closed on auth login BEFORE LoginUniversal!
	t.Setenv("XDG_CONFIG_HOME", canonicalTempDir(t))
	isolateVaultEnv(t)
	var outBuf, errBuf bytes.Buffer
	setupApp := newCLIApp(strings.NewReader(""), &outBuf, &errBuf)
	require.Equal(t, exitCodeOK, setupApp.execute(context.Background(), []string{
		"auth", "profile", "set", "bot-p", "--url", mockServer.URL, "--client-id", "bot", "--client-secret", "sec_123",
	}), errBuf.String())

	unsafeHits.Store(0)
	healthPayload.Store(`{}`)
	code, _, stderr = runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--profile", "bot-p",
		"auth", "login", "--universal", "--out-file", filepath.Join(privateDir, "tok"),
	)
	assert.Equal(t, exitCodeAuth, code)
	assert.Contains(t, stderr, reasonListenerMismatch)
	assert.Equal(t, int32(0), unsafeHits.Load())
}

func TestAgentSafeTokenFileRotationMidIssuanceStaysPinned(t *testing.T) {
	harness := newTestHarness(t)
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	future := now.Add(30 * time.Minute)

	harness.mustAdmin("", "project", "create", "demo", "--env", "prod")
	harness.mustAdmin("", "identity", "create", "target-bot", "--allow", "demo:prod:/=list")

	tokenA := harness.bootstrapToken
	tokenB := "bvd_different_rotated_identity_token_B"
	tokenFile := writeTestTokenFile(t, tokenA)

	var observedAuthOnMutation atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/auth/whoami" {
			// Simulate concurrent token-file rotation right when WhoAmI executes!
			_ = os.WriteFile(tokenFile, []byte(tokenB+"\n"), 0o600)
		} else if strings.HasSuffix(request.URL.Path, "/secrets") && request.Method == http.MethodPost {
			observedAuthOnMutation.Store(request.Header.Get("Authorization"))
		}
		targetURL := harness.adminURL + request.URL.RequestURI()
		proxyReq, err := http.NewRequestWithContext(request.Context(), request.Method, targetURL, request.Body)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		proxyReq.Header = request.Header.Clone()
		resp, err := http.DefaultClient.Do(proxyReq)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vals := range resp.Header {
			for _, v := range vals {
				writer.Header().Add(k, v)
			}
		}
		writer.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(writer, resp.Body)
	}))
	t.Cleanup(proxy.Close)

	rootDir := canonicalTempDir(t)
	privateDir := filepath.Join(canonicalTempDir(t), "priv")
	require.NoError(t, os.MkdirAll(privateDir, 0o700))
	require.NoError(t, os.Chmod(privateDir, 0o700))
	outFile := filepath.Join(privateDir, "minted.json")

	_, fsCfg := writeTestAgentSafePolicy(t, rootDir, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				Server:    proxy.URL,
				Listener:  client.ListenerAdmin,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpIdentitySecretCreate,
				Target:    "identity/target-bot",
				ExpiresAt: &future,
				Issuance: &agentSafeIssuanceRule{
					DestinationKind: string(credentialDestinationFile),
					OutFile:         outFile,
					IdentitySecretCreate: &agentSafeSecretCreateRule{
						Description: "pinned-test",
					},
				},
			},
		},
	})

	code, _, stderr := runAgentSafeCLI(t, "", fsCfg, now,
		"--agent-safe", "--json", "--url", proxy.URL, "--token-file", tokenFile,
		"identity", "secret", "create", "target-bot", "--description", "pinned-test", "--out-file", outFile,
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Equal(t, "Bearer "+tokenA, observedAuthOnMutation.Load(), "issuance must stay pinned to the exact token verified by WhoAmI")
}

type clockAdvancingReader struct {
	data    []byte
	offset  int
	onRead  func()
	tripped bool
}

func (r *clockAdvancingReader) Read(p []byte) (int, error) {
	if !r.tripped && r.onRead != nil {
		r.tripped = true
		r.onRead()
	}
	if r.offset >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	return n, nil
}

func TestAgentSafePlanExpiryDuringBlockingStdinDenied(t *testing.T) {
	harness := newTestHarness(t)
	tokenFile := writeTestTokenFile(t, harness.bootstrapToken)

	harness.mustAdmin("", "project", "create", "demo", "--env", "prod")
	harness.mustAdmin("", "folder", "create", "/db", "--project", "demo", "--env", "prod")

	var applyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/apply") {
			applyHits.Add(1)
		}
		targetURL := harness.adminURL + request.URL.RequestURI()
		proxyReq, err := http.NewRequestWithContext(request.Context(), request.Method, targetURL, request.Body)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		proxyReq.Header = request.Header.Clone()
		resp, err := http.DefaultClient.Do(proxyReq)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vals := range resp.Header {
			for _, v := range vals {
				writer.Header().Add(k, v)
			}
		}
		writer.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(writer, resp.Body)
	}))
	t.Cleanup(proxy.Close)

	// Preview to get a live plan ID.
	missingDir := canonicalTempDir(t)
	require.NoError(t, os.Chmod(missingDir, 0o755))
	missingCfg := &agentSafeFSConfig{
		policyPath:             filepath.Join(missingDir, "missing.json"),
		allowCurrentUserWithin: missingDir,
	}
	code, stdout, stderr := runAgentSafeCLI(t, "planned-secret", missingCfg, time.Now().UTC(),
		"--agent-safe", "--json", "--url", proxy.URL, "--token-file", tokenFile,
		"secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--stdin", "--dry-run",
	)
	require.Equal(t, exitCodeOK, code, stderr)
	var preview client.PlanResponse
	require.NoError(t, json.Unmarshal([]byte(stdout), &preview))

	// Operator policy expires at T+1s; stdin read advances clock to T+5s!
	startTime := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	expiresAt := startTime.Add(time.Second)
	currentTime := startTime

	rootDir := canonicalTempDir(t)
	_, fsCfg := writeTestAgentSafePolicy(t, rootDir, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				Server:    proxy.URL,
				Listener:  client.ListenerAdmin,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpSecretPut,
				Target:    "demo/prod/db/DB_PASS",
				ExpiresAt: &expiresAt,
				Plan:      &agentSafePlanRule{PlanID: preview.PlanID},
			},
		},
	})

	stdinReader := &clockAdvancingReader{
		data: []byte("planned-secret"),
		onRead: func() {
			currentTime = expiresAt.Add(5 * time.Second)
		},
	}

	var outBuf, errBuf bytes.Buffer
	app := newCLIApp(stdinReader, &outBuf, &errBuf)
	app.agentSafeFS = fsCfg
	app.nowFunc = func() time.Time { return currentTime }

	applyHits.Store(0)
	code = app.execute(context.Background(), []string{
		"--agent-safe", "--json", "--url", proxy.URL, "--token-file", tokenFile,
		"secret", "set", "DB_PASS", "--project", "demo", "--env", "prod", "--path", "/db", "--stdin", "--approve-plan", preview.PlanID,
	})
	assert.Equal(t, exitCodeAuth, code, "stdout=%s stderr=%s", outBuf.String(), errBuf.String())
	assert.Contains(t, errBuf.String(), reasonPolicyExpired)
	assert.Equal(t, int32(0), applyHits.Load(), "expired exception after blocking stdin must NEVER call ApplyPlan")
}

func TestAgentSafeProvisionExpiryBeforeSecretMintDenied(t *testing.T) {
	harness := newTestHarness(t)
	tokenFile := writeTestTokenFile(t, harness.bootstrapToken)
	harness.mustAdmin("", "project", "create", "demo", "--env", "prod")

	startTime := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	expiresAt := startTime.Add(time.Second)
	var nowAtomic atomic.Int64
	nowAtomic.Store(startTime.UnixNano())

	var secretMintCalls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/secrets") && request.Method == http.MethodPost {
			secretMintCalls.Add(1)
		}
		targetURL := harness.adminURL + request.URL.RequestURI()
		proxyReq, err := http.NewRequestWithContext(request.Context(), request.Method, targetURL, request.Body)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		proxyReq.Header = request.Header.Clone()
		resp, err := http.DefaultClient.Do(proxyReq)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vals := range resp.Header {
			for _, v := range vals {
				writer.Header().Add(k, v)
			}
		}
		writer.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(writer, resp.Body)

		// Advance clock past expiry as soon as CreateIdentity completes!
		if request.URL.Path == "/v1/admin/identities" && request.Method == http.MethodPost {
			nowAtomic.Store(expiresAt.Add(5 * time.Second).UnixNano())
		}
	}))
	t.Cleanup(proxy.Close)

	rootDir := canonicalTempDir(t)
	privateDir := filepath.Join(canonicalTempDir(t), "priv")
	require.NoError(t, os.MkdirAll(privateDir, 0o700))
	require.NoError(t, os.Chmod(privateDir, 0o700))
	outFile := filepath.Join(privateDir, "late-agent.json")

	_, fsCfg := writeTestAgentSafePolicy(t, rootDir, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				Server:    proxy.URL,
				Listener:  client.ListenerAdmin,
				Identity:  "bootstrap-admin",
				Operation: agentSafeOpIdentityProvision,
				Target:    "identity/late-agent",
				ExpiresAt: &expiresAt,
				Issuance: &agentSafeIssuanceRule{
					DestinationKind: string(credentialDestinationFile),
					OutFile:         outFile,
					Provision: &agentSafeProvisionRule{
						Name:              "late-agent",
						ID:                "late-agent",
						SecretDescription: "device enrollment",
						AgentAccess:       client.AgentAccessMetadata,
						Network:           client.NetworkScopePrivateOnly,
						TokenTTLSeconds:   model.AgentMaxTokenTTLSeconds,
						MaxTTLSeconds:     model.AgentMaxLifetimeSeconds,
						Allow:             []string{"demo:prod:/=list"},
					},
				},
			},
		},
	})

	var outBuf, errBuf bytes.Buffer
	app := newCLIApp(strings.NewReader(""), &outBuf, &errBuf)
	app.agentSafeFS = fsCfg
	app.nowFunc = func() time.Time { return time.Unix(0, nowAtomic.Load()).UTC() }

	code := app.execute(context.Background(), []string{
		"--agent-safe", "--json", "--url", proxy.URL, "--token-file", tokenFile,
		"identity", "provision", "late-agent", "--id", "late-agent", "--agent",
		"--allow", "demo:prod:/=list", "--out-file", outFile,
	})
	assert.Equal(t, exitCodeAuth, code, "stdout=%s stderr=%s", outBuf.String(), errBuf.String())
	assert.Contains(t, errBuf.String(), reasonPolicyExpired)
	assert.Equal(t, int32(0), secretMintCalls.Load(), "expired exception after CreateIdentity must NEVER call CreateClientSecret")
	_, statErr := os.Stat(outFile)
	assert.True(t, os.IsNotExist(statErr))
}

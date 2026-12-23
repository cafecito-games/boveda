// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/cafecito-games/boveda/sdk/go"
)

func buildBovedaTestBinary(t *testing.T) string {
	t.Helper()
	binName := "boveda-test-bin"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "build boveda binary: %s", string(output))
	return binPath
}

func isolatedSubprocessEnv(homeDir, xdgConfigDir string, extra ...string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"USERPROFILE=" + homeDir,
		"XDG_CONFIG_HOME=" + xdgConfigDir,
	}
	if tmpDir := os.Getenv("TMPDIR"); tmpDir != "" {
		env = append(env, "TMPDIR="+tmpDir)
	}
	if tempDir := os.Getenv("TEMP"); tempDir != "" {
		env = append(env, "TEMP="+tempDir)
	}
	if systemRoot := os.Getenv("SystemRoot"); systemRoot != "" {
		env = append(env, "SystemRoot="+systemRoot)
	}
	return append(env, extra...)
}

func TestAgentSafeSubprocessRealBinaryIsolatedHome(t *testing.T) {
	harness := newTestHarness(t)
	harness.mustAdmin("", "project", "create", "demo", "--env", "prod")
	harness.mustAdmin("subproc-secret-val", "secret", "set", "API_KEY", "--project", "demo", "--env", "prod", "--stdin")

	var apiHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		apiHits.Add(1)
		targetURL := harness.adminURL + request.URL.RequestURI()
		req, err := http.NewRequestWithContext(request.Context(), request.Method, targetURL, request.Body)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		req.Header = request.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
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

	bovedaBin := buildBovedaTestBinary(t)
	isolatedHome := canonicalTempDir(t)
	isolatedXDG := filepath.Join(isolatedHome, "xdg")
	require.NoError(t, os.MkdirAll(isolatedXDG, 0o700))
	tokenFile := filepath.Join(isolatedHome, "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(harness.bootstrapToken+"\n"), 0o600))

	// Place a fake workspace policy in cwd to prove workspace files NEVER override system policy.
	workspaceDir := canonicalTempDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(workspaceDir, "agent-safe.json"), []byte(`{"schema_version":1,"exceptions":[]}`), 0o644))

	runBin := func(extraEnv []string, args ...string) (int, string, string) {
		cmd := exec.Command(bovedaBin, args...)
		cmd.Dir = workspaceDir
		cmd.Env = isolatedSubprocessEnv(isolatedHome, isolatedXDG, extraEnv...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr)
			code = exitErr.ExitCode()
		}
		return code, stdout.String(), stderr.String()
	}

	// 1. Enabled via BOVEDA_AGENT_SAFE=1: metadata succeeds, secret get is denied with 0 HTTP requests!
	apiHits.Store(0)
	code, stdout, stderr := runBin([]string{"BOVEDA_AGENT_SAFE=1"},
		"--json", "--url", proxy.URL, "--token-file", tokenFile,
		"secret", "list", "--project", "demo", "--env", "prod",
	)
	require.Equal(t, exitCodeOK, code, "stdout=%s stderr=%s", stdout, stderr)
	assert.Contains(t, stdout, `"API_KEY"`)
	assert.NotContains(t, stdout, "subproc-secret-val")
	assert.Equal(t, int32(1), apiHits.Load())

	apiHits.Store(0)
	code, stdout, stderr = runBin([]string{"BOVEDA_AGENT_SAFE=1"},
		"--agent-safe=false", "--json", "--url", proxy.URL, "--token-file", tokenFile,
		"secret", "get", "API_KEY", "--project", "demo", "--env", "prod",
	)
	assert.Equal(t, exitCodeAuth, code, "stdout=%s stderr=%s", stdout, stderr)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, reasonOperationDenied)
	assert.Equal(t, int32(0), apiHits.Load(), "blocked command in subprocess must make 0 HTTP calls")

	// 2. Sentinel in unknown flag must never leak in subprocess stderr!
	sentinel := "SUBPROC_PARSE_SENTINEL_77777"
	apiHits.Store(0)
	code, stdout, stderr = runBin([]string{"BOVEDA_AGENT_SAFE=true"},
		"--json", "--"+sentinel+"="+sentinel, "version",
	)
	assert.Equal(t, exitCodeUsage, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, reasonParseError)
	assert.NotContains(t, stderr, sentinel)
	assert.Equal(t, int32(0), apiHits.Load())

	// 3. Disabled mode (BOVEDA_AGENT_SAFE=0): secret get succeeds normally!
	apiHits.Store(0)
	code, stdout, stderr = runBin([]string{"BOVEDA_AGENT_SAFE=0"},
		"--url", proxy.URL, "--token-file", tokenFile,
		"secret", "get", "API_KEY", "--project", "demo", "--env", "prod", "--raw",
	)
	require.Equal(t, exitCodeOK, code, "stderr=%s", stderr)
	assert.Equal(t, "subproc-secret-val", stdout)
	assert.Equal(t, int32(1), apiHits.Load())
}

// TestAgentSafeSubprocessHelperProcess is invoked as an isolated child process by
// TestAgentSafeSubprocessFakePolicyAndSyntheticConsumer to exercise positive policy
// exceptions with isolated HOME, fake policy filesystem, API request counters, and a
// synthetic consumer binary without exposing any production policy-path env override.
func TestAgentSafeSubprocessHelperProcess(t *testing.T) {
	policyPath := os.Getenv("BOVEDA_TEST_SUBPROC_POLICY_PATH")
	rootBoundary := os.Getenv("BOVEDA_TEST_SUBPROC_ROOT_BOUNDARY")
	if policyPath == "" || rootBoundary == "" {
		return
	}
	dashIdx := -1
	for i, arg := range os.Args {
		if arg == "--" {
			dashIdx = i
			break
		}
	}
	if dashIdx < 0 {
		t.Fatal("missing -- separator in helper process args")
	}
	cliArgs := os.Args[dashIdx+1:]
	app := newCLIApp(os.Stdin, os.Stdout, os.Stderr)
	app.agentSafeFS = &agentSafeFSConfig{
		policyPath:             policyPath,
		allowCurrentUserWithin: rootBoundary,
	}
	os.Exit(app.execute(context.Background(), cliArgs))
}

func TestAgentSafeSubprocessFakePolicyAndSyntheticConsumer(t *testing.T) {
	harness := newTestHarness(t)
	harness.mustAdmin("", "project", "create", "app", "--env", "prod")
	harness.mustAdmin("", "folder", "create", "/svc", "--project", "app", "--env", "prod")
	sentinel := "SUBPROC_CONSUMER_SECRET_55555"
	recordFile := filepath.Join(canonicalTempDir(t), "subproc-observed.json")
	harness.mustAdmin(sentinel, "secret", "set", "API_KEY", "--project", "app", "--env", "prod", "--path", "/svc", "--stdin")
	harness.mustAdmin(recordFile, "secret", "set", "RECORD_PATH", "--project", "app", "--env", "prod", "--path", "/svc", "--stdin")

	harness.mustAdmin("", "identity", "create", "subproc-bot", "--network", "any", "--allow", "app:prod:/svc/**=list,read")
	mintOut := harness.mustAdmin("", "--json", "identity", "secret", "create", "subproc-bot", "--stdout")
	var minted client.CreateClientSecretResponse
	require.NoError(t, json.Unmarshal([]byte(mintOut), &minted))
	loginOut := harness.mustAdmin("", "--json", "--url", harness.workloadURL, "auth", "login", "--universal",
		"--client-id", minted.ClientID, "--client-secret", minted.ClientSecret, "--stdout")
	var tokResp client.TokenResponse
	require.NoError(t, json.Unmarshal([]byte(loginOut), &tokResp))

	var secretFetches atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/secrets") {
			secretFetches.Add(1)
		}
		targetURL := harness.workloadURL + request.URL.RequestURI()
		req, err := http.NewRequestWithContext(request.Context(), request.Method, targetURL, request.Body)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		req.Header = request.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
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
	binPath, binSHA := buildSyntheticConsumerBinary(t, rootDir)
	workDir := filepath.Join(rootDir, "wd")
	require.NoError(t, os.MkdirAll(workDir, 0o755))
	require.NoError(t, os.Chmod(workDir, 0o755))

	future := time.Now().UTC().Add(time.Hour)
	policyPath, _ := writeTestAgentSafePolicy(t, rootDir, agentSafePolicy{
		SchemaVersion: 1,
		Exceptions: []agentSafeException{
			{
				ID:        "subproc-run",
				Server:    proxy.URL,
				Listener:  client.ListenerWorkload,
				Identity:  "subproc-bot",
				Operation: agentSafeOpRun,
				Target:    "app/prod/svc",
				ExpiresAt: &future,
				Run: &agentSafeRunRule{
					Executable: binPath,
					SHA256:     binSHA,
					Args:       []string{"--check"},
					WorkingDir: workDir,
					Project:    "app",
					Env:        "prod",
					Path:       "/svc",
				},
			},
		},
	})

	isolatedHome := canonicalTempDir(t)
	isolatedXDG := filepath.Join(isolatedHome, "xdg")
	require.NoError(t, os.MkdirAll(isolatedXDG, 0o700))
	tokenFile := filepath.Join(isolatedHome, "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(tokResp.AccessToken+"\n"), 0o600))

	cmd := exec.Command(
		os.Args[0],
		"-test.run=^TestAgentSafeSubprocessHelperProcess$",
		"--",
		"--json", "--url", proxy.URL, "--token-file", tokenFile,
		"run", "--project", "app", "--env", "prod", "--path", "/svc", "--", binPath, "--check",
	)
	cmd.Dir = workDir
	cmd.Env = isolatedSubprocessEnv(
		isolatedHome,
		isolatedXDG,
		"BOVEDA_AGENT_SAFE=1",
		"HOST_CANARY_ENV=SHOULD_NOT_BE_INHERITED",
		"BOVEDA_TEST_SUBPROC_POLICY_PATH="+policyPath,
		"BOVEDA_TEST_SUBPROC_ROOT_BOUNDARY="+rootDir,
	)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), "stdout=%s stderr=%s", stdout.String(), stderr.String())
	assert.Empty(t, stderr.String())
	assert.Contains(t, stdout.String(), `"exit_code": 0`)
	assert.NotContains(t, stdout.String(), sentinel)
	assert.NotContains(t, stdout.String(), "CHILD_STDOUT_SENTINEL_LEAK_9999")
	assert.NotContains(t, stderr.String(), "CHILD_STDERR_SENTINEL_LEAK_8888")
	assert.Equal(t, int32(1), secretFetches.Load())

	rawObs, err := os.ReadFile(recordFile)
	require.NoError(t, err)
	var obs struct {
		Args []string          `json:"args"`
		Env  map[string]string `json:"env"`
	}
	require.NoError(t, json.Unmarshal(rawObs, &obs))
	assert.Equal(t, []string{"--check"}, obs.Args)
	assert.Equal(t, sentinel, obs.Env["API_KEY"])
	_, hasHostCanary := obs.Env["HOST_CANARY_ENV"]
	assert.False(t, hasHostCanary)
}

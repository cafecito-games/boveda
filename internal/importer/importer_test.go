// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package importer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cafecito-games/boveda/internal/model"
)

type memoryTarget struct {
	mu              sync.Mutex
	projects        map[string]string
	environments    map[string]bool
	folders         map[string]bool
	secrets         map[string][]byte
	notes           map[string]string
	corruptReadback map[string][]byte
}

func newMemoryTarget() *memoryTarget {
	return &memoryTarget{
		projects:        make(map[string]string),
		environments:    make(map[string]bool),
		folders:         make(map[string]bool),
		secrets:         make(map[string][]byte),
		notes:           make(map[string]string),
		corruptReadback: make(map[string][]byte),
	}
}

func (t *memoryTarget) EnsureProject(_ context.Context, slug, displayName string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.projects[slug] = displayName
	return nil
}

func (t *memoryTarget) EnsureEnvironment(_ context.Context, project, environment string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.environments[project+"/"+environment] = true
	return nil
}

func (t *memoryTarget) EnsureFolder(_ context.Context, project, environment, folderPath string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.folders[project+"/"+environment+":"+folderPath] = true
	return nil
}

func (t *memoryTarget) PutSecret(_ context.Context, project, environment, folderPath, name string, value []byte, notes string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := secretMapKey(project, environment, folderPath, name)
	t.secrets[key] = append([]byte(nil), value...)
	t.notes[key] = notes
	return nil
}

func (t *memoryTarget) GetSecret(_ context.Context, project, environment, folderPath, name string) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := secretMapKey(project, environment, folderPath, name)
	if corrupted, ok := t.corruptReadback[key]; ok {
		return append([]byte(nil), corrupted...), nil
	}
	value, ok := t.secrets[key]
	if !ok {
		return nil, model.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}

func secretMapKey(project, environment, folderPath, name string) string {
	return project + "\x00" + environment + "\x00" + folderPath + "\x00" + name
}

func TestImportInfisicalUniversalAuthNestedFoldersAndVerify(t *testing.T) {
	t.Parallel()

	pemPrivateKey := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\nline-two-of-pem\n-----END PRIVATE KEY-----\n"
	trailingNewlineValue := "token-with-trailing-newline\n"
	literalReferenceValue := "keep-${UNEXPANDED_REF}-verbatim"
	expectedToken := "inf_tok_live_12345"

	var loginCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v1/auth/universal-auth/login":
			if request.Method != http.MethodPost {
				t.Errorf("login method = %s, want POST", request.Method)
			}
			var body struct {
				ClientID     string `json:"clientId"`
				ClientSecret string `json:"clientSecret"`
			}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Errorf("decode login request: %v", err)
			}
			if body.ClientID != "client-123" || body.ClientSecret != "secret-456" {
				http.Error(writer, "invalid credentials", http.StatusUnauthorized)
				return
			}
			loginCalls.Add(1)
			_ = json.NewEncoder(writer).Encode(map[string]string{"accessToken": expectedToken})

		case "/api/v2/folders":
			if request.Header.Get("Authorization") != "Bearer "+expectedToken {
				http.Error(writer, "unauthorized", http.StatusUnauthorized)
				return
			}
			query := request.URL.Query()
			if query.Get("projectId") != "proj-uuid-1" {
				http.Error(writer, "wrong projectId", http.StatusBadRequest)
				return
			}
			environment := query.Get("environment")
			folderPath := query.Get("path")

			switch environment + ":" + folderPath {
			case "prod:/":
				// Standard {"folders": [...]} envelope with inline nested child folder.
				_ = json.NewEncoder(writer).Encode(map[string]any{
					"folders": []map[string]any{
						{"id": "f1", "name": "deploy", "path": "/deploy"},
						{
							"id":   "f2",
							"name": "control",
							"path": "/",
							"folders": []map[string]any{
								{"id": "f3", "name": "nodes"},
							},
						},
					},
				})
			case "prod:/control/nodes":
				// Direct JSON array response variant.
				_ = json.NewEncoder(writer).Encode([]map[string]any{
					{"id": "f4", "name": "latte", "path": "/control/nodes"},
				})
			case "dev:/":
				_ = json.NewEncoder(writer).Encode(map[string]any{
					"folders": []map[string]any{
						{"id": "f5", "name": "client", "path": "/client"},
					},
				})
			default:
				_ = json.NewEncoder(writer).Encode(map[string]any{"folders": []any{}})
			}

		case "/api/v4/secrets":
			if request.Header.Get("Authorization") != "Bearer "+expectedToken {
				http.Error(writer, "unauthorized", http.StatusUnauthorized)
				return
			}
			query := request.URL.Query()
			if query.Get("viewSecretValue") != "true" ||
				query.Get("expandSecretReferences") != "false" ||
				query.Get("includeImports") != "false" {
				http.Error(writer, "unexpected query flags", http.StatusBadRequest)
				return
			}
			environment := query.Get("environment")
			secretPath := query.Get("secretPath")

			switch environment + ":" + secretPath {
			case "prod:/":
				_ = json.NewEncoder(writer).Encode(map[string]any{
					"secrets": []map[string]any{
						{"secretKey": "linode_token", "secretValue": trailingNewlineValue, "secretComment": "Linode API"},
					},
				})
			case "prod:/deploy":
				_ = json.NewEncoder(writer).Encode(map[string]any{
					"secrets": []map[string]any{
						{"secretKey": "github_app_key", "secretValue": pemPrivateKey, "secretComment": "PEM key"},
						{"secretKey": "template_literal", "secretValue": literalReferenceValue},
					},
				})
			case "prod:/control/nodes/latte":
				_ = json.NewEncoder(writer).Encode(map[string]any{
					"secrets": []map[string]any{
						{"secretKey": "node_cert", "secretValue": pemPrivateKey},
					},
				})
			case "dev:/client":
				_ = json.NewEncoder(writer).Encode(map[string]any{
					"secrets": []map[string]any{
						{"secretKey": "api_url", "secretValue": "https://dev.example.com"},
					},
				})
			default:
				_ = json.NewEncoder(writer).Encode(map[string]any{"secrets": []any{}})
			}

		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	target := newMemoryTarget()
	report, err := ImportInfisical(context.Background(), InfisicalOptions{
		Host:            server.URL,
		ClientID:        "client-123",
		ClientSecret:    "secret-456",
		SourceProjectID: "proj-uuid-1",
		TargetProject:   "uzirctl",
		Environments:    []string{"prod", "dev"},
		Verify:          true,
		HTTPClient:      server.Client(),
	}, target)
	if err != nil {
		t.Fatalf("ImportInfisical failed: %v", err)
	}

	if loginCalls.Load() != 1 {
		t.Fatalf("expected 1 login call, got %d", loginCalls.Load())
	}
	// Folders: prod (/, /control, /control/nodes, /control/nodes/latte, /deploy) + dev (/, /client) = 7.
	if report.FoldersFound != 7 {
		t.Fatalf("FoldersFound = %d, want 7", report.FoldersFound)
	}
	if report.SecretsFound != 5 || report.SecretsWritten != 5 || report.SecretsVerified != 5 {
		t.Fatalf("unexpected counts: found=%d written=%d verified=%d", report.SecretsFound, report.SecretsWritten, report.SecretsVerified)
	}
	if len(report.Items) != 5 {
		t.Fatalf("len(report.Items) = %d, want 5", len(report.Items))
	}
	for _, item := range report.Items {
		if item.Status != "verified" {
			t.Fatalf("item %+v has status %q, want verified", item, item.Status)
		}
		if item.SHA256 == "" {
			t.Fatalf("item %+v missing SHA256", item)
		}
	}

	// Verify exact bytes for PEM key, trailing newline, and unexpanded reference.
	gotPEM := target.secrets[secretMapKey("uzirctl", "prod", "/deploy", "github_app_key")]
	if !bytes.Equal(gotPEM, []byte(pemPrivateKey)) {
		t.Fatalf("PEM bytes mismatch: got %q, want %q", gotPEM, pemPrivateKey)
	}
	gotTrailing := target.secrets[secretMapKey("uzirctl", "prod", "/", "linode_token")]
	if !bytes.Equal(gotTrailing, []byte(trailingNewlineValue)) {
		t.Fatalf("trailing newline bytes mismatch: got %q, want %q", gotTrailing, trailingNewlineValue)
	}
	if target.notes[secretMapKey("uzirctl", "prod", "/", "linode_token")] != "Linode API" {
		t.Fatalf("expected comment to be preserved as notes")
	}
	gotLiteral := target.secrets[secretMapKey("uzirctl", "prod", "/deploy", "template_literal")]
	if string(gotLiteral) != literalReferenceValue {
		t.Fatalf("literal reference mismatch: got %q, want %q", gotLiteral, literalReferenceValue)
	}
}

func TestImportInfisicalDryRun(t *testing.T) {
	t.Parallel()

	secretValue := "dry-run-value\n"
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer direct-token" {
			http.Error(writer, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch request.URL.Path {
		case "/api/v2/folders":
			_ = json.NewEncoder(writer).Encode(map[string]any{"folders": []any{}})
		case "/api/v4/secrets":
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"secrets": []map[string]any{
					{"secretKey": "api_key", "secretValue": secretValue},
				},
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	report, err := ImportInfisical(context.Background(), InfisicalOptions{
		Host:            server.URL,
		AccessToken:     "direct-token",
		SourceProjectID: "proj-1",
		TargetProject:   "uzir-agents",
		Environments:    []string{"dev"},
		DryRun:          true,
		Verify:          true,
		HTTPClient:      server.Client(),
	}, nil)
	if err != nil {
		t.Fatalf("dry-run ImportInfisical failed: %v", err)
	}

	if !report.DryRun {
		t.Fatalf("expected report.DryRun = true")
	}
	if report.SecretsFound != 1 || report.SecretsWritten != 0 || report.SecretsVerified != 0 {
		t.Fatalf("unexpected dry-run counts: %+v", report)
	}
	if len(report.Items) != 1 {
		t.Fatalf("expected 1 dry-run item, got %d", len(report.Items))
	}
	if report.Items[0].Status != "dry_run" ||
		report.Items[0].ByteLength != len(secretValue) ||
		report.Items[0].SHA256 != model.DigestBytes([]byte(secretValue)) {
		t.Fatalf("unexpected dry-run item: %+v", report.Items[0])
	}
}

func TestImportInfisicalVerifyDetectsByteMismatch(t *testing.T) {
	t.Parallel()

	secretValue := "super-sensitive-value\n"
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v2/folders":
			_ = json.NewEncoder(writer).Encode(map[string]any{"folders": []any{}})
		case "/api/v4/secrets":
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"secrets": []map[string]any{
					{"secretKey": "signing_key", "secretValue": secretValue},
				},
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	target := newMemoryTarget()
	// Simulate target stripping trailing newline.
	target.corruptReadback[secretMapKey("uzirctl", "prod", "/", "signing_key")] = []byte("super-sensitive-value")

	_, err := ImportInfisical(context.Background(), InfisicalOptions{
		Host:            server.URL,
		AccessToken:     "tok",
		SourceProjectID: "proj-1",
		TargetProject:   "uzirctl",
		Environments:    []string{"prod"},
		Verify:          true,
		HTTPClient:      server.Client(),
	}, target)
	if err == nil {
		t.Fatalf("expected verification error on byte mismatch")
	}
	if !strings.Contains(err.Error(), "byte parity mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), "super-sensitive-value") {
		t.Fatalf("verification error leaked secret plaintext: %v", err)
	}
}

func TestImportInfisicalTokenRefreshRetryAndRootPath(t *testing.T) {
	t.Parallel()

	var loginCount atomic.Int32
	var secretsAttempt atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v1/auth/universal-auth/login":
			count := loginCount.Add(1)
			_ = json.NewEncoder(writer).Encode(map[string]string{
				"accessToken": fmt.Sprintf("token-%d", count),
			})
		case "/api/v2/folders":
			if request.URL.Query().Get("path") != "/client" {
				t.Errorf("expected root path /client, got %q", request.URL.Query().Get("path"))
			}
			_ = json.NewEncoder(writer).Encode(map[string]any{"folders": []any{}})
		case "/api/v4/secrets":
			attempt := secretsAttempt.Add(1)
			if attempt == 1 {
				// Transient 503 should retry.
				http.Error(writer, "temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			if attempt == 2 && request.Header.Get("Authorization") == "Bearer token-1" {
				// 401 should trigger a single Universal Auth re-login to token-2.
				http.Error(writer, "token expired", http.StatusUnauthorized)
				return
			}
			if request.Header.Get("Authorization") != "Bearer token-2" {
				http.Error(writer, "expected refreshed token", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"secrets": []map[string]any{
					{"secretKey": "client_flag", "secretValue": "enabled"},
				},
			})
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	target := newMemoryTarget()
	report, err := ImportInfisical(context.Background(), InfisicalOptions{
		Host:            server.URL,
		ClientID:        "cid",
		ClientSecret:    "csec",
		SourceProjectID: "proj-agents",
		TargetProject:   "uzir-agents",
		Environments:    []string{"dev"},
		RootPath:        "/client",
		Verify:          true,
		HTTPClient:      server.Client(),
	}, target)
	if err != nil {
		t.Fatalf("ImportInfisical with retry/refresh failed: %v", err)
	}
	if loginCount.Load() != 2 {
		t.Fatalf("expected 2 login calls after 401 refresh, got %d", loginCount.Load())
	}
	if report.SecretsVerified != 1 {
		t.Fatalf("expected 1 verified secret, got %d", report.SecretsVerified)
	}
	if !target.folders["uzir-agents/dev:/client"] {
		t.Fatalf("expected /client folder to be ensured on target")
	}
}

func TestImportInfisicalValidationErrors(t *testing.T) {
	t.Parallel()

	target := newMemoryTarget()
	cases := []struct {
		name    string
		options InfisicalOptions
		target  Target
	}{
		{
			name: "invalid host",
			options: InfisicalOptions{
				Host:            "ftp://invalid",
				AccessToken:     "tok",
				SourceProjectID: "p",
				TargetProject:   "uzirctl",
				Environments:    []string{"prod"},
			},
			target: target,
		},
		{
			name: "missing auth",
			options: InfisicalOptions{
				SourceProjectID: "p",
				TargetProject:   "uzirctl",
				Environments:    []string{"prod"},
			},
			target: target,
		},
		{
			name: "missing source project",
			options: InfisicalOptions{
				AccessToken:   "tok",
				TargetProject: "uzirctl",
				Environments:  []string{"prod"},
			},
			target: target,
		},
		{
			name: "invalid target slug",
			options: InfisicalOptions{
				AccessToken:     "tok",
				SourceProjectID: "p",
				TargetProject:   "Bad Slug!",
				Environments:    []string{"prod"},
			},
			target: target,
		},
		{
			name: "missing environments",
			options: InfisicalOptions{
				AccessToken:     "tok",
				SourceProjectID: "p",
				TargetProject:   "uzirctl",
			},
			target: target,
		},
		{
			name: "nil target when not dry run",
			options: InfisicalOptions{
				AccessToken:     "tok",
				SourceProjectID: "p",
				TargetProject:   "uzirctl",
				Environments:    []string{"prod"},
			},
			target: nil,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			_, err := ImportInfisical(context.Background(), testCase.options, testCase.target)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", testCase.name)
			}
			if !errors.Is(err, model.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s, got %v", testCase.name, err)
			}
		})
	}
}

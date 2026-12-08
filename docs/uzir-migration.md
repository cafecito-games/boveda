# Migrating `cafecito-games/uzir` from Infisical to Boveda

This runbook migrates `cafecito-games/uzir` off hosted Infisical onto a self-hosted Boveda server backed by Linode Object Storage. It is structured so either a human operator or an AI coding agent can execute every step in order without guessing paths, policies, or workflow contracts.

## What Improves After Migration

| Area | Hosted Infisical (Before) | Self-Hosted Boveda (After) |
|---|---|---|
| CI read scope (`uzir-ci`) | Project-wide Viewer across all of `uzirctl` (including `/uziredit` and `/client` release-signing backups) | Folder-scoped policy: allows `uzirctl/prod/**`, explicitly **denies** `/uziredit/**` and `/client/**` |
| Write & CA network boundary | Public SaaS API for all identities | Split listener: `control` and write-capable identities locked to `network_scope: private_only` (Admin/Tailscale listener only) |
| Machine identity blast radius | Shared Universal Auth credential across hosts | Unlimited per-host identities (`uzirctl-<host>`, `agent-<host>`) for surgical revocation |
| Secret byte fidelity | Strips trailing spaces; single-secret GET hangs on hosted API | Exact-byte storage (`UTF-8` and raw binary), atomic single-secret GET and folder listing |
| Blacksmith PR plans | Exchanges GitHub OIDC JWT against `app.infisical.com` | Exchanges GitHub OIDC JWT against `https://boveda.uzir.net` over direct TLS 1.3 — zero Tailscale required on Blacksmith |
| Recurring cost | Per-identity / RBAC paywall | `$5/mo` Linode Nanode (or co-located) + existing Linode Object Storage bucket |

---

## 1. Provision the Boveda Server on Linode

### 1.1 Object Storage Bucket

Create (or designate) a dedicated Linode Object Storage bucket (e.g. `uzir-boveda-prod` in `us-east-1`) and **enable Bucket Versioning** so every encrypted object write and delete retains immutable S3 history for disaster recovery.

Create a scoped Object Storage access keypair with read/write permission limited to `uzir-boveda-prod`.

### 1.2 Compute & DNS

Provision a `$5/mo` Linode Nanode (Ubuntu 24.04 LTS, 1 GB RAM) — or co-locate on an existing small infra/observe VM — with:

- **Firewall:** Allow inbound TCP `443` (and `80` for ACME HTTP-01) from the internet for Caddy. Keep `8443` and `8444` strictly on `127.0.0.1` (never open them in Cloud Firewall).
- **Cloudflare DNS:** Create an `A`/`AAAA` record for `boveda.uzir.net` pointing at the VM's public IP with **DNS-only (grey cloud)** enabled so Caddy terminates TLS 1.3 directly with no third-party MITM proxy inspecting bearer tokens or secrets.
- **Tailscale:** Join the VM to your tailnet (`tailscale up`) so operators and private-only brokers can reach the Admin Listener.

### 1.3 Install Binary, Master Key, and Config

On the Boveda VM:

```sh
# Install static Linux binary (replace version/arch as needed)
curl -fsSL https://github.com/cafecito-games/boveda/releases/latest/download/boveda_linux_amd64.tar.gz \
  | sudo tar -xz -C /usr/local/bin boveda
sudo chmod 0755 /usr/local/bin/boveda

# Create dedicated system user and config directory
sudo useradd --system --no-create-home --shell /usr/sbin/nologin boveda
sudo install -d -m 0750 -o root -g boveda /etc/boveda

# Initialize Master Key (KEK), starter config, and one-time bootstrap admin token
sudo boveda init \
  --kek-file /etc/boveda/master.kek \
  --config /etc/boveda/boveda.yaml
```

**Back up `/etc/boveda/master.kek` offline immediately** (e.g. in your password manager / encrypted offline recovery kit). S3 holds only ciphertext wrapped by this KEK; without it, objects in S3 cannot be decrypted.

Configure `/etc/boveda/boveda.yaml` from [`server/configs/example.yaml`](../server/configs/example.yaml):

- `server.workload_listen: "127.0.0.1:8443"`
- `server.admin_listen: "127.0.0.1:8444"`
- `server.public_url: "https://boveda.uzir.net"`
- `storage.driver: "s3"`, `endpoint: "https://us-east-1.linodeobjects.com"`, `bucket: "uzir-boveda-prod"`, `prefix: "boveda"`
- `storage.access_key_env: "BOVEDA_S3_ACCESS_KEY"`, `secret_key_env: "BOVEDA_S3_SECRET_KEY"`
- `storage.kek_file: "/run/credentials/boveda.service/master.kek"` (when using `LoadCredential` in `boveda.service`) or `"/etc/boveda/master.kek"` (if chowned `boveda:boveda` mode `0400`)
- `auth.bootstrap_admin_token_env: "BOVEDA_BOOTSTRAP_ADMIN_TOKEN"`

Write the root-owned environment file `/etc/boveda/boveda.env` (mode `0600`):

```sh
sudo install -m 0600 -o root -g root /dev/null /etc/boveda/boveda.env
sudo tee /etc/boveda/boveda.env >/dev/null <<'EOF'
BOVEDA_S3_ACCESS_KEY=<linode-object-storage-access-key>
BOVEDA_S3_SECRET_KEY=<linode-object-storage-secret-key>
BOVEDA_BOOTSTRAP_ADMIN_TOKEN=<bootstrap-token-from-boveda-init>
EOF
```

### 1.4 Start Systemd, Caddy, and Tailscale Serve

```sh
# Install and start Boveda
sudo install -m 0644 server/configs/systemd/boveda.service /etc/systemd/system/boveda.service
sudo systemctl daemon-reload
sudo systemctl enable --now boveda.service
sudo systemctl status boveda.service

# Public Workload Listener (:8443 only) via Caddy TLS 1.3
sudo install -m 0644 server/configs/Caddyfile.example /etc/caddy/Caddyfile
sudo systemctl reload caddy

# Private Admin Listener (:8444) over Tailscale Serve
sudo tailscale serve --bg --https=443 http://127.0.0.1:8444
```

Verify both listeners:

```sh
# Public workload listener: healthz succeeds, admin returns 404
curl -fsS https://boveda.uzir.net/v1/healthz
curl -s -o /dev/null -w '%{http_code}\n' https://boveda.uzir.net/v1/admin/status   # expect 404

# Private admin listener (from a tailnet workstation)
export BOVEDA_URL="https://boveda.<your-tailnet>.ts.net"
export BOVEDA_TOKEN="<bootstrap-token>"
boveda admin status --json
```

Create your permanent operator admin identity, switch to it, then **remove `BOVEDA_BOOTSTRAP_ADMIN_TOKEN`** from `/etc/boveda/boveda.env` and restart `boveda.service`.

---

## 2. Create Projects & Least-Privilege Identity Topology

All commands in this section target the **private Admin Listener** (`BOVEDA_URL=https://boveda.<your-tailnet>.ts.net`).

### 2.1 Projects & Environments

Map `uzir`'s three Infisical projects directly to clean slugs:

| Infisical Project | Infisical UUID | Boveda Project Slug | Environments | Contents |
|---|---|---|---|---|
| `uzirctl` | `74225a84-58fc-4195-bb48-0c29e4186399` | `uzirctl` | `prod` | Provider tokens, DB/VM env extras, Ed25519 keys (`/keys`), node mTLS certs (`/control/nodes/*`), deploy keys (`/deploy`), and backup-only release material (`/uziredit`, `/client/ios`, `/client/android`) |
| `control` | `fa78fa4f-d449-431a-b7a1-74c38fc8b2fd` | `control` | `prod` | Isolated control-plane CA private key (`control.IsCAPrivateKey`) |
| `Uzir Agents` | `80b85f73-4b17-4143-9387-f537c9e91e22` | `uzir-agents` | `dev` | Read-only game client config under `/client` (`AUTH__BASE_URL`, etc.) |

```sh
boveda project create uzirctl --display-name "Uzir Infrastructure" --env prod
boveda project create control --display-name "Uzir Control Plane CA" --env prod
boveda project create uzir-agents --display-name "Uzir Agents" --env dev
```

### 2.2 Declarative Identity Manifests

Apply these least-privilege identities using `boveda identity apply -f -`:

#### 1. `uzir-ci` (GitHub Actions OIDC — read-only, excludes backup-only release keys)

`network_scope: any` permits ephemeral Blacksmith runners (`infrastructure-plan.yml`) and self-hosted runners (`production`) to authenticate directly to `https://boveda.uzir.net` over TLS 1.3 with zero Tailscale dependency. Explicit `deny` rules close the Infisical free-plan widening on `/uziredit/**` and `/client/**`.

```sh
boveda identity apply -f - <<'YAML'
id: uzir-ci
name: uzir-ci
description: Read-only GitHub Actions OIDC identity for uzir CI/CD and sandboxed infra plans
auth_type: oidc
network_scope: any
token_ttl_seconds: 7200
max_ttl_seconds: 7200
oidc:
  provider: github
  issuer: https://token.actions.githubusercontent.com
  audience: https://boveda.uzir.net
  subject: "repo:cafecito-games/uzir:environment:*"
  claims:
    repository:
      - "cafecito-games/uzir"
    ref:
      - "refs/heads/main"
    environment:
      - "production"
      - "infrastructure-plan"
policies:
  - effect: allow
    projects: ["uzirctl"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["list", "read"]
  - effect: deny
    projects: ["uzirctl"]
    environments: ["prod"]
    paths: ["/uziredit/**", "/client/**"]
    actions: ["*"]
YAML
```

Verify both OIDC claim matching and path policy evaluation before touching any workflow:

```sh
# 1. Simulate valid Blacksmith plan claim -> must allow
boveda identity oidc test uzir-ci \
  --claim iss=https://token.actions.githubusercontent.com \
  --claim aud=https://boveda.uzir.net \
  --claim sub=repo:cafecito-games/uzir:environment:infrastructure-plan \
  --claim repository=cafecito-games/uzir \
  --claim ref=refs/heads/main \
  --claim environment=infrastructure-plan \
  --json

# 2. Simulate PR branch claim -> must reject
boveda identity oidc test uzir-ci \
  --claim iss=https://token.actions.githubusercontent.com \
  --claim aud=https://boveda.uzir.net \
  --claim sub=repo:cafecito-games/uzir:pull_request \
  --claim repository=cafecito-games/uzir \
  --claim ref=refs/pull/999/merge \
  --json

# 3. Verify path policy boundaries on public workload listener
boveda identity policy check uzir-ci --action read --project uzirctl --env prod --path /deploy/ghcr_token --listener workload --json
boveda identity policy check uzir-ci --action read --project uzirctl --env prod --path /uziredit/developer_id_p12_base64 --listener workload --json
boveda identity policy check uzir-ci --action read --project uzirctl --env prod --path /client/ios/match_password --listener workload --json
boveda identity policy check uzir-ci --action read --project control --env prod --path /control/ca/key --listener workload --json
```

Expected decisions: `/deploy/ghcr_token` -> **allowed**; `/uziredit/...`, `/client/ios/...`, and `control` -> **denied**.

> **Note for `admin-deploy.yml`:** `admin-deploy.yml` passes `INFISICAL_CONTROL_PROJECT_ID` only if it reads the CA private key; verify whether it actually needs `control` access. If a self-hosted production deploy workflow legitimately requires reading `control`, create a separate `uzir-ci-control` identity pinned to `network_scope: private_only` and `environment: ["production"]` so Blacksmith PR plans can never touch `control`.

#### 2. Per-Host `uzirctl` Operator & Infra Box Identities (`private_only`)

Create one Universal Auth identity per workstation or infra box (e.g. `uzirctl-macbook`, `uzirctl-fabrica`) so compromising or retiring a single machine is a one-command revocation:

```sh
boveda identity apply -f - <<'YAML'
id: uzirctl-fabrica
name: uzirctl-fabrica
description: Write-capable uzirctl infrastructure identity for fabrica (tailnet only)
auth_type: universal
network_scope: private_only
token_ttl_seconds: 900
max_ttl_seconds: 7200
policies:
  - effect: allow
    projects: ["uzirctl", "control"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["list", "read", "write", "delete"]
YAML

# Mint a client secret (printed once; store immediately in the host broker or keychain)
boveda identity secret create uzirctl-fabrica --description "fabrica broker initial secret" --json
```

#### 3. Per-Host Read-Only `uzir-agent` Identities

For coding-agent boxes and workstations that materialize `client/uzir.local.cfg`:

```sh
boveda identity apply -f - <<'YAML'
id: uzir-agent-fabrica
name: uzir-agent-fabrica
description: Read-only game client config identity for fabrica
auth_type: universal
network_scope: private_only
token_ttl_seconds: 900
max_ttl_seconds: 7200
policies:
  - effect: allow
    projects: ["uzir-agents"]
    environments: ["dev"]
    paths: ["/client", "/client/**"]
    actions: ["list", "read"]
YAML

boveda identity secret create uzir-agent-fabrica --description "fabrica agent broker secret" --json
```

Set `network_scope: any` instead of `private_only` only for an agent box that does not sit on your tailnet and must reach `https://boveda.uzir.net` publicly.

---

## 3. Import All 3 Projects from Infisical and Verify Parity

Ensure your shell holds Boveda admin credentials (`BOVEDA_URL` pointing at the private Admin Listener, `BOVEDA_TOKEN` set) and source Infisical credentials. Always run `--dry-run` first, then run the real import with `--verify` to confirm byte-for-byte SHA-256 parity on every secret.

```sh
# 1. uzirctl (main infrastructure project)
source ~/.uzir/infisical-env.sh uzirctl
boveda import infisical \
  --infisical-project-id 74225a84-58fc-4195-bb48-0c29e4186399 \
  --infisical-env prod \
  --target-project uzirctl \
  --target-env prod \
  --dry-run --json

boveda import infisical \
  --infisical-project-id 74225a84-58fc-4195-bb48-0c29e4186399 \
  --infisical-env prod \
  --target-project uzirctl \
  --target-env prod \
  --verify --json

# 2. control (isolated CA private key project)
boveda import infisical \
  --infisical-project-id fa78fa4f-d449-431a-b7a1-74c38fc8b2fd \
  --infisical-env prod \
  --target-project control \
  --target-env prod \
  --dry-run --json

boveda import infisical \
  --infisical-project-id fa78fa4f-d449-431a-b7a1-74c38fc8b2fd \
  --infisical-env prod \
  --target-project control \
  --target-env prod \
  --verify --json

# 3. uzir-agents ("Uzir Agents" dev:/client config)
source ~/.uzir/infisical-env.sh agent
boveda import infisical \
  --infisical-project-id 80b85f73-4b17-4143-9387-f537c9e91e22 \
  --infisical-env dev \
  --target-project uzir-agents \
  --target-env dev \
  --dry-run --json

boveda import infisical \
  --infisical-project-id 80b85f73-4b17-4143-9387-f537c9e91e22 \
  --infisical-env dev \
  --target-project uzir-agents \
  --target-env dev \
  --verify --json
```

Spot-check folder structure and secret counts without printing values:

```sh
boveda folder list --project uzirctl --env prod --recursive --json
boveda secret list --project uzirctl --env prod --path / --recursive --json
boveda secret list --project control --env prod --path / --recursive --json
boveda secret list --project uzir-agents --env dev --path /client --json
```

---

## 4. Add the Native `boveda` Backend to `uzirctl`

Add the public Go SDK to `tools/uzirctl/go.mod`:

```sh
cd tools/uzirctl
go get github.com/cafecito-games/boveda@latest
```

Create `tools/uzirctl/internal/secrets/boveda.go` implementing `SecretsBackend` (`Get`, `Set`, `Delete`) while preserving:

- The exact key shape `uzirctl/<environment>/<folder...>/<name>`
- `control.IsCAPrivateKey(key)` isolation into `BOVEDA_CONTROL_PROJECT` (defaulting to `control` when set)
- Authentication precedence matching `infisical.go`:
  1. `BOVEDA_TOKEN_FILE` (local `boveda agent` tmpfs sink — re-read on every auth / `401`)
  2. `BOVEDA_TOKEN` (pre-exchanged session token, e.g. inside the Blacksmith plan sandbox)
  3. `BOVEDA_IDENTITY_ID` + GitHub OIDC (`BOVEDA_OIDC_JWT` or `ACTIONS_ID_TOKEN_REQUEST_URL` / `ACTIONS_ID_TOKEN_REQUEST_TOKEN`)
  4. `BOVEDA_CLIENT_ID` + `BOVEDA_CLIENT_SECRET` (Universal Auth)
- Per-folder caching via `sdk/go` so multi-key `uzirctl` plans fetch each folder once.

```go
package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	bovedaclient "github.com/cafecito-games/boveda/sdk/go"
	"uzir.net/tools/uzirctl/internal/control"
)

const (
	bovedaURLVar            = "BOVEDA_URL"
	bovedaProjectVar        = "BOVEDA_PROJECT"
	bovedaControlProjectVar = "BOVEDA_CONTROL_PROJECT"
	bovedaTokenVar          = "BOVEDA_TOKEN"
	bovedaTokenFileVar      = "BOVEDA_TOKEN_FILE"
	bovedaClientIDVar       = "BOVEDA_CLIENT_ID"
	bovedaClientSecretVar   = "BOVEDA_CLIENT_SECRET"
	bovedaIdentityIDVar     = "BOVEDA_IDENTITY_ID"
	bovedaOIDCJWTVar        = "BOVEDA_OIDC_JWT"
	bovedaOIDCAudienceVar   = "BOVEDA_OIDC_AUDIENCE"
	bovedaKeyRootSegment    = "uzirctl"
	bovedaKeyMinSegments    = 3
)

// BovedaBackend resolves secrets from a Boveda server using sdk/go.
// The CA private key is isolated in the control project; every other key
// lives in the main uzirctl project.
type BovedaBackend struct {
	project        string
	controlProject string
	client         *bovedaclient.Client

	mutex       sync.Mutex
	folderCache map[string]map[string]string
}

func NewBovedaBackend() (*BovedaBackend, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv(bovedaURLVar)), "/")
	project := strings.TrimSpace(os.Getenv(bovedaProjectVar))
	controlProject := strings.TrimSpace(os.Getenv(bovedaControlProjectVar))
	token := strings.TrimSpace(os.Getenv(bovedaTokenVar))
	tokenFile := strings.TrimSpace(os.Getenv(bovedaTokenFileVar))
	clientID := strings.TrimSpace(os.Getenv(bovedaClientIDVar))
	clientSecret := strings.TrimSpace(os.Getenv(bovedaClientSecretVar))
	identityID := strings.TrimSpace(os.Getenv(bovedaIdentityIDVar))
	oidcJWT := strings.TrimSpace(os.Getenv(bovedaOIDCJWTVar))
	oidcAudience := strings.TrimSpace(os.Getenv(bovedaOIDCAudienceVar))
	githubRequestURL := strings.TrimSpace(os.Getenv(githubOIDCRequestURLVar))
	githubRequestToken := strings.TrimSpace(os.Getenv(githubOIDCRequestTokenVar))

	if baseURL == "" {
		return nil, fmt.Errorf("boveda backend: %s is required", bovedaURLVar)
	}
	if project == "" {
		project = bovedaKeyRootSegment
	}

	var options []bovedaclient.Option
	switch {
	case tokenFile != "":
		options = append(options, bovedaclient.WithTokenFile(tokenFile))
	case token != "":
		options = append(options, bovedaclient.WithToken(token))
	case identityID != "":
		if oidcAudience == "" {
			oidcAudience = baseURL
		}
		if oidcJWT == "" && (githubRequestURL == "" || githubRequestToken == "") {
			return nil, fmt.Errorf("boveda backend: %s requires %s or GitHub OIDC env vars", bovedaIdentityIDVar, bovedaOIDCJWTVar)
		}
		options = append(options, bovedaclient.WithGitHubOIDC(identityID, oidcAudience, oidcJWT))
	case clientID != "" && clientSecret != "":
		options = append(options, bovedaclient.WithUniversalAuth(clientID, clientSecret))
	default:
		return nil, fmt.Errorf("boveda backend: configure %s, %s, %s, or %s+%s",
			bovedaTokenFileVar, bovedaTokenVar, bovedaIdentityIDVar, bovedaClientIDVar, bovedaClientSecretVar)
	}

	client, err := bovedaclient.New(baseURL, options...)
	if err != nil {
		return nil, fmt.Errorf("boveda backend: %w", err)
	}
	return &BovedaBackend{
		project:        project,
		controlProject: controlProject,
		client:         client,
		folderCache:    make(map[string]map[string]string),
	}, nil
}

type bovedaSecretReference struct {
	project     string
	environment string
	folder      string
	name        string
}

func (r bovedaSecretReference) cacheKey() string {
	return r.project + "\x00" + r.environment + "\x00" + r.folder
}

func parseBovedaKey(key string) (bovedaSecretReference, error) {
	segments := strings.Split(key, "/")
	if len(segments) < bovedaKeyMinSegments || segments[0] != bovedaKeyRootSegment {
		return bovedaSecretReference{}, fmt.Errorf("boveda: invalid secret key %q: expected %q/<environment>/[folder/...]<name>", key, bovedaKeyRootSegment)
	}
	if slices.Contains(segments, "") {
		return bovedaSecretReference{}, fmt.Errorf("boveda: invalid secret key %q: empty path segment", key)
	}
	environment := segments[1]
	name := segments[len(segments)-1]
	folder := "/" + strings.Join(segments[2:len(segments)-1], "/")
	if folder != "/" {
		folder = strings.TrimSuffix(folder, "/")
	}
	return bovedaSecretReference{environment: environment, folder: folder, name: name}, nil
}

func (b *BovedaBackend) resolveProject(key string, reference *bovedaSecretReference) error {
	reference.project = b.project
	if !control.IsCAPrivateKey(key) {
		return nil
	}
	if b.controlProject == "" {
		return fmt.Errorf("%s is not set", bovedaControlProjectVar)
	}
	reference.project = b.controlProject
	return nil
}

func (b *BovedaBackend) Get(ctx context.Context, key string) (string, error) {
	reference, err := parseBovedaKey(key)
	if err != nil {
		return "", err
	}
	if err := b.resolveProject(key, &reference); err != nil {
		return "", fmt.Errorf("boveda get %q: %w", key, err)
	}

	values, err := b.folderSecrets(ctx, reference)
	if err != nil {
		return "", fmt.Errorf("boveda get %q: %w", key, err)
	}
	value, ok := values[reference.name]
	if !ok {
		return "", fmt.Errorf("boveda get %q: %w", key, ErrNotFound)
	}
	return value, nil
}

func (b *BovedaBackend) Set(ctx context.Context, key string, value string) error {
	reference, err := parseBovedaKey(key)
	if err != nil {
		return err
	}
	if err := b.resolveProject(key, &reference); err != nil {
		return fmt.Errorf("boveda set %q: %w", key, err)
	}

	defer b.invalidateFolder(reference)
	if _, err := b.client.PutSecret(ctx, reference.project, reference.environment, reference.folder, reference.name, []byte(value), true); err != nil {
		return fmt.Errorf("boveda set %q: %w", key, err)
	}
	return nil
}

func (b *BovedaBackend) Delete(ctx context.Context, key string) error {
	reference, err := parseBovedaKey(key)
	if err != nil {
		return err
	}
	if err := b.resolveProject(key, &reference); err != nil {
		return fmt.Errorf("boveda delete %q: %w", key, err)
	}

	defer b.invalidateFolder(reference)
	if err := b.client.DeleteSecret(ctx, reference.project, reference.environment, reference.folder, reference.name); err != nil {
		if errors.Is(err, bovedaclient.ErrNotFound) {
			return fmt.Errorf("boveda delete %q: %w", key, ErrNotFound)
		}
		return fmt.Errorf("boveda delete %q: %w", key, err)
	}
	return nil
}

func (b *BovedaBackend) folderSecrets(ctx context.Context, reference bovedaSecretReference) (map[string]string, error) {
	cacheKey := reference.cacheKey()
	b.mutex.Lock()
	cached, ok := b.folderCache[cacheKey]
	b.mutex.Unlock()
	if ok {
		return cached, nil
	}

	items, err := b.client.ListSecrets(ctx, reference.project, reference.environment, reference.folder, false, true)
	if err != nil {
		if errors.Is(err, bovedaclient.ErrNotFound) {
			return b.cacheFolder(cacheKey, map[string]string{}), nil
		}
		return nil, err
	}

	values := make(map[string]string, len(items))
	for _, item := range items {
		raw, decodeErr := bovedaclient.DecodeSecretValue(item)
		if decodeErr != nil {
			return nil, decodeErr
		}
		values[item.Name] = string(raw)
	}
	return b.cacheFolder(cacheKey, values), nil
}

func (b *BovedaBackend) cacheFolder(cacheKey string, values map[string]string) map[string]string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.folderCache[cacheKey] = values
	return values
}

func (b *BovedaBackend) invalidateFolder(reference bovedaSecretReference) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	delete(b.folderCache, reference.cacheKey())
}
```

> Verify the exact `sdk/go` option and method signatures in your installed `github.com/cafecito-games/boveda/sdk/go` tag with `go doc github.com/cafecito-games/boveda/sdk/go`.

Wire `case "boveda": return NewBovedaBackend()` into `tools/uzirctl/internal/secrets/backend.go`. During migration, keep `infisical` available so `UZIRCTL_SECRETS_BACKEND=boveda` can be rolled out per host and per workflow before making `boveda` the default.

---

## 5. Migrate `scripts/agent/fetch-local-config.sh`

`fetch-local-config.sh` previously logged into Infisical with `curl`, listed `dev:/client`, transformed `AUTH__BASE_URL` -> `auth/base_url` under `[uzir]`, preserved machine-local keys (`dev/capture_fixture`, `dev/simulated_safe_area_insets`, etc.), refused git-tracked targets, and wrote mode `0600`.

With Boveda, `boveda export` replaces the entire `curl` + Python merge loop directly:

```bash
#!/usr/bin/env bash
set -euo pipefail

CFG="${UZIR_LOCAL_CFG:-client/uzir.local.cfg}"
PROJECT="${BOVEDA_PROJECT:-uzir-agents}"
ENV_SLUG="${BOVEDA_ENV:-dev}"
FOLDER="${BOVEDA_FOLDER:-/client}"

# Never write a path git tracks: uzir.local.cfg is gitignored on purpose.
if git -C "$(dirname "$CFG")" ls-files --error-unmatch "$(basename "$CFG")" >/dev/null 2>&1; then
  echo "refusing to write $CFG: it is tracked by git" >&2
  exit 1
fi

export_args=(
  export
  --project "$PROJECT"
  --env "$ENV_SLUG"
  --path "$FOLDER"
  --format ini
  --section uzir
  --merge-file "$CFG"
)

if [ "${PRINT_ONLY:-0}" = "1" ]; then
  boveda "${export_args[@]}" --stdout
else
  umask 077
  boveda "${export_args[@]}" --out-file "$CFG" --mode 0600
fi
```

Key behaviors preserved:
- Works seamlessly whether the caller authenticated via `BOVEDA_TOKEN_FILE` (broker sink), `boveda auth profile` (macOS Keychain), or `BOVEDA_CLIENT_ID`/`BOVEDA_CLIENT_SECRET`.
- Preserves any machine-local keys already in `client/uzir.local.cfg` that are absent from `uzir-agents/dev:/client`.
- Never writes to a git-tracked file and keeps mode `0600`.

---

## 6. Migrate Credential Bridge & Token Broker (`boveda agent`)

### 6.1 Replace `install-infisical-agent.sh` with `boveda-agent@.service`

On each Linux agent/infra host (such as `fabrica`):

1. Install the `boveda` binary to `/usr/local/bin/boveda`.
2. Create the dedicated broker user and reader group (matching the existing `uzir-agents` reader group design):
   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin boveda-agent
   sudo groupadd --system uzir-agents || true
   sudo usermod -aG uzir-agents "$USER"
   ```
3. Store the host's per-machine Universal Auth credentials under `/etc/boveda/` readable only by `boveda-agent`:
   ```sh
   sudo install -d -m 0750 -o boveda-agent -g boveda-agent /etc/boveda
   printf '%s' "$CLIENT_ID"     | sudo tee /etc/boveda/uzirctl.client-id >/dev/null
   printf '%s' "$CLIENT_SECRET" | sudo tee /etc/boveda/uzirctl.client-secret >/dev/null
   sudo chown boveda-agent:boveda-agent /etc/boveda/uzirctl.client-id /etc/boveda/uzirctl.client-secret
   sudo chmod 0400 /etc/boveda/uzirctl.client-id /etc/boveda/uzirctl.client-secret
   ```
4. Write `/etc/boveda/agent-uzirctl.yaml` (mode `0440`, `boveda-agent:boveda-agent`) from [`server/configs/agent.example.yaml`](../server/configs/agent.example.yaml):
   ```yaml
   url: "https://boveda.<your-tailnet>.ts.net"
   client_id_file: "/etc/boveda/uzirctl.client-id"
   client_secret_file: "/etc/boveda/uzirctl.client-secret"
   sink_path: "/run/boveda/uzirctl-token"
   sink_mode: 0640
   renew_ratio: 0.7
   ```
   Repeat for `agent` profile (`/etc/boveda/agent-agent.yaml` -> `/run/boveda/agent-token`).
5. Install [`server/configs/systemd/boveda-agent@.service`](../server/configs/systemd/boveda-agent@.service) and start both profiles:
   ```sh
   sudo install -m 0644 server/configs/systemd/boveda-agent@.service /etc/systemd/system/boveda-agent@.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now boveda-agent@agent.service boveda-agent@uzirctl.service
   ```
6. Verify the reader user can read the tmpfs sink and authenticate:
   ```sh
   runuser -u "$USER" -g uzir-agents -- test -r /run/boveda/uzirctl-token
   BOVEDA_URL="https://boveda.<your-tailnet>.ts.net" \
     BOVEDA_TOKEN_FILE=/run/boveda/uzirctl-token \
     boveda auth whoami --json
   ```

### 6.2 Replace `scripts/setup/infisical-env.sh` with `boveda-env.sh`

Map the two profiles in `scripts/setup/boveda-env.sh` (symlinked at `~/.uzir/boveda-env.sh`) with the exact same `broker` -> `keychain` -> `file` precedence:

| Profile | Exports |
|---|---|
| `agent` (default) | `UZIRCTL_SECRETS_BACKEND=boveda`, `BOVEDA_URL=https://boveda.<your-tailnet>.ts.net`, `BOVEDA_PROJECT=uzir-agents`, `BOVEDA_TOKEN_FILE=/run/boveda/agent-token` (or keychain/file credentials), unsets `BOVEDA_CONTROL_PROJECT` |
| `uzirctl` | `UZIRCTL_SECRETS_BACKEND=boveda`, `BOVEDA_URL=https://boveda.<your-tailnet>.ts.net`, `BOVEDA_PROJECT=uzirctl`, `BOVEDA_CONTROL_PROJECT=control`, `BOVEDA_TOKEN_FILE=/run/boveda/uzirctl-token` |

On macOS workstations, operators can also use `boveda auth profile set` directly (backed by macOS Keychain) and invoke `boveda` or `uzirctl` without any shell bridge.

---

## 7. Migrate GitHub Actions Workflows

### 7.1 Repository Variables

Add these repository variables in `cafecito-games/uzir` (Settings -> Secrets and variables -> Actions -> Variables):

| Variable | Value |
|---|---|
| `BOVEDA_URL` | `https://boveda.uzir.net` |
| `BOVEDA_PROJECT` | `uzirctl` |
| `BOVEDA_CONTROL_PROJECT` | `control` |
| `BOVEDA_IDENTITY_ID` | `uzir-ci` |

### 7.2 Production `[self-hosted, linux, infra]` Workflows

Update these workflows (keeping `environment: production` and `permissions: { id-token: write }`):

- `.github/workflows/api-deploy.yml`
- `.github/workflows/admin-deploy.yml`
- `.github/workflows/provision.yml`
- `.github/workflows/infrastructure-apply.yml`
- `.github/workflows/infrastructure-state-repair.yml`
- `.github/workflows/database-backups.yml`
- `.github/workflows/control-cert-check.yml`
- `.github/workflows/tailscale-key-check.yml`
- `.github/workflows/disk-usage-check.yml`

Replace the Infisical env block in each job with:

```yaml
env:
  UZIRCTL_SECRETS_BACKEND: boveda
  BOVEDA_URL: ${{ vars.BOVEDA_URL }}
  BOVEDA_PROJECT: ${{ vars.BOVEDA_PROJECT }}
  BOVEDA_IDENTITY_ID: ${{ vars.BOVEDA_IDENTITY_ID }}
```

(Keep `BOVEDA_CONTROL_PROJECT: ${{ vars.BOVEDA_CONTROL_PROJECT }}` only on jobs that legitimately access the control CA private key, paired with a `private_only` identity.)

### 7.3 Sandboxed Blacksmith PR Plans (`infrastructure-plan.yml`)

`infrastructure-plan.yml` runs on ephemeral `blacksmith-4vcpu-ubuntu-2404` VMs with **zero `uses:` steps** in the `plan` job and **no Tailscale access**. Because Boveda's Workload Listener is served directly at `https://boveda.uzir.net` behind Caddy TLS 1.3 and `uzir-ci` has `network_scope: any`, Blacksmith reaches Boveda over public HTTPS with zero network tunneling.

Generate the exact zero-`uses:` snippet directly from Boveda:

```sh
boveda identity snippet uzir-ci --format github-actions-curl
```

1. **In `.github/workflows/infrastructure-plan.yml` (`plan` job):**
   - Replace `env:` entries:
     ```yaml
     env:
       UZIRCTL_REPO_PATH: ${{ github.workspace }}
       UZIRCTL_SECRETS_BACKEND: boveda
       BOVEDA_URL: ${{ vars.BOVEDA_URL }}
       BOVEDA_PROJECT: ${{ vars.BOVEDA_PROJECT }}
       BOVEDA_IDENTITY_ID: ${{ vars.BOVEDA_IDENTITY_ID }}
     ```
   - Update the `Mint audience-fixed OIDC JWT` step so `audience` is `https://boveda.uzir.net` (matching `server.public_url`) and exports `BOVEDA_OIDC_JWT`:
     ```bash
     set -euo pipefail
     case "$ACTIONS_ID_TOKEN_REQUEST_URL" in
       *\?*) SEPARATOR='&' ;;
       *) SEPARATOR='?' ;;
     esac
     OIDC_AUDIENCE=$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$BOVEDA_URL")
     OIDC_RESPONSE=$(curl --fail --silent --show-error --location \
       -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
       "${ACTIONS_ID_TOKEN_REQUEST_URL}${SEPARATOR}audience=${OIDC_AUDIENCE}")
     BOVEDA_OIDC_JWT=$(python3 -c \
       'import json,sys; value=json.load(sys.stdin).get("value", ""); value or sys.exit("OIDC response contained no token"); print(value)' \
       <<< "$OIDC_RESPONSE")
     echo "::add-mask::$BOVEDA_OIDC_JWT"
     echo "BOVEDA_OIDC_JWT=$BOVEDA_OIDC_JWT" >> "$GITHUB_ENV"
     ```
   - Pass `--env BOVEDA_URL --env BOVEDA_IDENTITY_ID --env BOVEDA_OIDC_JWT --env BOVEDA_PROJECT --env UZIRCTL_SECRETS_BACKEND` into `docker run`.

2. **In `.github/scripts/run_infra_plan_sandbox.sh`:**
   Replace the Infisical OIDC exchange block with Boveda's `/v1/auth/oidc/login`:
   ```bash
   LOGIN_BODY=$(jq -cn \
     --arg identity_id "$BOVEDA_IDENTITY_ID" \
     --arg jwt "$BOVEDA_OIDC_JWT" \
     '{identity_id: $identity_id, jwt: $jwt}')
   if ! LOGIN_RESPONSE=$(curl --fail --silent --show-error \
     --header 'Content-Type: application/json' \
     --data "$LOGIN_BODY" \
     "${BOVEDA_URL%/}/v1/auth/oidc/login"); then
     printf '## Infrastructure Plan\n\n❌ Boveda OIDC login failed. Review the workflow logs.\n' > "$COMMENT_FILE"
     exit 1
   fi
   if ! BOVEDA_TOKEN=$(printf '%s' "$LOGIN_RESPONSE" | jq -er '.access_token | select(length > 0)'); then
     printf '## Infrastructure Plan\n\n❌ Boveda OIDC login returned no access token.\n' > "$COMMENT_FILE"
     exit 1
   fi
   export BOVEDA_TOKEN
   unset BOVEDA_OIDC_JWT
   ```
   Update workflow invariant tests (`validate_infra_workflows.py`) to assert `BOVEDA_*` variables and `environment: production` / `environment: infrastructure-plan`.

---

## 8. Cutover Checklist & Infisical Decommission

Execute in order and check off every item before cancelling Infisical:

- [ ] **DR backup verified:** `/etc/boveda/master.kek` is backed up offline; `boveda admin backup --out-file boveda-snapshot.enc` succeeds; Linode Object Storage Bucket Versioning is enabled.
- [ ] **Bootstrap token removed:** `BOVEDA_BOOTSTRAP_ADMIN_TOKEN` removed from `/etc/boveda/boveda.env` and `boveda.service` restarted.
- [ ] **Parity verified:** `boveda import infisical --verify` passed with zero mismatches for `uzirctl`, `control`, and `uzir-agents`.
- [ ] **Policy boundaries verified:** `boveda identity policy check` confirms `uzir-ci` cannot read `/uziredit/**`, `/client/**`, or `control`, and `private_only` identities fail on `https://boveda.uzir.net`.
- [ ] **Workstation & agent brokers live:** `boveda-agent@agent.service` and `boveda-agent@uzirctl.service` running on Linux hosts; `fetch-local-config.sh` writes identical `client/uzir.local.cfg` (diff against pre-cutover copy).
- [ ] **Sandboxed PR plan green:** Trigger `/infra plan <sha>` on a test PR and verify Blacksmith completes a clean plan against `https://boveda.uzir.net`.
- [ ] **Production workflow green:** Run a read-only production workflow (`control-cert-check.yml` or `disk-usage-check.yml`) against Boveda and confirm clean audit entries via `boveda audit list --actor uzir-ci --since 1h --json`.
- [ ] **Default backend switched:** Change `tools/uzirctl/internal/secrets/backend.go` default from `"infisical"` to `"boveda"` and ship updated `uzirctl`.
- [ ] **Infisical decommissioned:**
  - Stop and disable `uzir-infisical-agent@*.service` on all Linux hosts; remove `/etc/uzir/infisical/` and `~/.uzir/infisical-*.env`.
  - Delete macOS Keychain items `uzir-agent-secrets` and `uzirctl-infisical`.
  - Remove `INFISICAL_*` repository variables in GitHub Actions.
  - Revoke all Infisical machine identities and archive/close the Infisical organization.

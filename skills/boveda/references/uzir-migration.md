# Agent Playbook: Migrating `cafecito-games/uzir` from Infisical to Boveda

Full operator & code reference: `docs/uzir-migration.md` in `cafecito-games/boveda`.

## Target Topology

| Infisical Project | Infisical UUID | Boveda Slug | Env | Policy Upgrade |
|---|---|---|---|---|
| `uzirctl` | `74225a84-58fc-4195-bb48-0c29e4186399` | `uzirctl` | `prod` | `uzir-ci` reads `/**` **except** denied `/uziredit/**` and `/client/**` |
| `control` | `fa78fa4f-d449-431a-b7a1-74c38fc8b2fd` | `control` | `prod` | Isolated CA private key (`control.IsCAPrivateKey`); `private_only` identities only |
| `Uzir Agents` | `80b85f73-4b17-4143-9387-f537c9e91e22` | `uzir-agents` | `dev` | Per-host `uzir-agent-<host>` identities read `/client` and `/client/**` only |

## Execution Sequence

1. **Server readiness (Admin Listener over Tailscale):**
   - Confirm `https://boveda.uzir.net/v1/healthz` returns `200` and `/v1/admin/status` returns `404` publicly.
   - Confirm `boveda admin status --json` succeeds against the private Tailscale Admin Listener.
   - Confirm Linode Object Storage Bucket Versioning is enabled and `/etc/boveda/master.kek` is backed up offline.

2. **Create projects & apply identities:**
   - Create `uzirctl` (`prod`), `control` (`prod`), `uzir-agents` (`dev`).
   - Apply `uzir-ci` (GitHub OIDC, `network_scope: any`, `audience: https://boveda.uzir.net`, `repository: cafecito-games/uzir`, `ref: refs/heads/main`, `environment: [production, infrastructure-plan]`, `token_ttl_seconds: 7200`, `max_ttl_seconds: 7200`, allow `uzirctl/prod/**` `list,read`, deny `/uziredit/**` and `/client/**`).
   - Apply per-host `uzirctl-<host>` (`private_only`, `uzirctl` + `control`) and `uzir-agent-<host>` (`uzir-agents/dev:/client/**`).
   - Verify with `boveda identity oidc test uzir-ci --json` and `boveda identity policy check uzir-ci ... --json`.

3. **Import & verify byte-for-byte parity:**
   - Run `boveda import infisical --dry-run --json` then `--verify --json` for all three projects (`uzirctl`, `control`, `uzir-agents`).
   - Confirm zero verification mismatches and inspect counts with `boveda secret list --recursive --json` (metadata only — never reveal values).

4. **Update `cafecito-games/uzir` code & scripts:**
   - Add `tools/uzirctl/internal/secrets/boveda.go` using `github.com/cafecito-games/boveda/pkg/client`, preserving `uzirctl/<env>/<folder...>/<name>`, `control.IsCAPrivateKey` routing to `BOVEDA_CONTROL_PROJECT`, `BOVEDA_TOKEN_FILE` sink support, and GitHub OIDC. Wire `case "boveda":` into `tools/uzirctl/internal/secrets/backend.go`.
   - Migrate `scripts/agent/fetch-local-config.sh` to `boveda export --project uzir-agents --env dev --path /client --format ini --section uzir --merge-file "$CFG" --out-file "$CFG" --mode 0600` (keeping the git-tracked file guard).
   - Migrate `scripts/setup/infisical-env.sh` and `install-infisical-agent.sh` to `boveda-env.sh` + `boveda-agent@.service` (`/run/boveda/<profile>-token`, mode `0640`, reader group `uzir-agents`).

5. **Update GitHub Actions workflows:**
   - Set repo variables `BOVEDA_URL=https://boveda.uzir.net`, `BOVEDA_PROJECT=uzirctl`, `BOVEDA_CONTROL_PROJECT=control`, `BOVEDA_IDENTITY_ID=uzir-ci`.
   - Switch `[self-hosted, linux, infra]` production workflows (`api-deploy.yml`, `admin-deploy.yml`, `provision.yml`, `infrastructure-apply.yml`, `infrastructure-state-repair.yml`, `database-backups.yml`, `control-cert-check.yml`, `tailscale-key-check.yml`, `disk-usage-check.yml`) to `UZIRCTL_SECRETS_BACKEND: boveda` and `BOVEDA_*`.
   - Update `.github/workflows/infrastructure-plan.yml` (zero `uses:` steps in `plan` job, Blacksmith runner) and `.github/scripts/run_infra_plan_sandbox.sh` using `boveda identity snippet uzir-ci --format github-actions-curl` against `https://boveda.uzir.net/v1/auth/oidc/login` (zero Tailscale required on Blacksmith).
   - Update workflow invariant tests (`validate_infra_workflows.py`).

6. **Cutover & cleanup:**
   - Validate broker sinks on Linux boxes, diff `client/uzir.local.cfg`, run a test `/infra plan <sha>` on Blacksmith, and verify audit entries via `boveda audit list --actor uzir-ci --since 1h --json`.
   - Flip `uzirctl`'s default backend to `boveda`, disable `uzir-infisical-agent@*.service`, delete `~/.uzir/infisical-*.env` and old macOS Keychain items, remove `INFISICAL_*` GitHub variables, and revoke Infisical identities.

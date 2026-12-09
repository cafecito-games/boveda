---
name: boveda
description: Manage secrets, folders, projects, environments, machine identities, path policies, GitHub Actions OIDC trust, local token brokers (`boveda agent`), and Infisical migrations with the Boveda CLI (github.com/cafecito-games/boveda). Use when setting up local CLI profiles and defaults, reading/writing/exporting secrets, running commands with injected secrets (`boveda run`), configuring GitHub OIDC or scoped machine identities, migrating from Infisical, or operating a Boveda server.
---

# Boveda CLI

Use `boveda` to manage encrypted secrets, projects, folders, machine identities, OIDC trust policies, and audit logs on a self-hosted Boveda server without exposing raw secret values in chat, terminal logs, or committed files.

## Connect a new machine to an existing server

If a user asks to connect this machine and supplies an enrollment file, install the CLI
for the host OS and architecture using the repository README if needed. The file is
issued by an authenticated operator using `boveda identity provision --json` and contains
a client secret. Pass its path directly to the CLI without opening it in chat or printing
it in the terminal.

```sh
boveda auth enroll --from-file "$ENROLLMENT_FILE" --json
boveda --profile "$ENROLLED_PROFILE" auth whoami --json
```

Enrolled client secrets are stored in the local credential vault (default `auto`: OS keyring — macOS Keychain with per-binary ACL, Linux Secret Service/KWallet, Windows Credential Manager — with an `XChaCha20-Poly1305` encrypted-file fallback, never plaintext in `profiles.json`). Pass `--session-only` to `boveda auth enroll` or `boveda auth profile set` to exchange the client secret for a short-lived session token and avoid persisting the long-lived client secret altogether. Use `boveda auth vault status --json` to inspect active backends and `boveda auth vault migrate --json` to migrate any legacy plaintext profile credentials.

Use the profile name returned by enrollment for `ENROLLED_PROFILE`. Clear conflicting
`BOVEDA_*` connection overrides for the verification command. Pass `--default` to enroll
when the user wants this profile to become the default. Report the verified identity
and listener. If no enrollment file is available, ask the operator for one using a secure
transfer. A `private_only` enrollment needs the reachable private Admin Listener URL in
the file. For the operator workflow, follow the repository README’s **Admin provisioning**
section to choose the policy scope, verify it, and deliver the enrollment file.

## Set up local CLI defaults

After verifying a new enrollment, prompt the user to save the project and environment
they normally use with that profile. Also offer this setup when an existing user asks
to stop repeating scope flags. Use the profile and slugs already provided by the user,
and ask for any missing choices. List saved profile names with
`boveda auth profile list --json` when needed. If the user has no saved profile,
guide them through enrollment above or save their existing rotating token file with
`boveda auth profile set work --url "$BOVEDA_URL" --token-file "$BOVEDA_TOKEN_FILE" --json`,
using their chosen profile name.

Check that the installed CLI supports defaults with `boveda secret list --help`.
The scope flags should mention the selected profile's configured defaults. If support
is missing, help the user upgrade and use explicit scope flags in the meantime.

With the user's chosen scope, create or update `~/.config/boveda/config.yaml`
or `$XDG_CONFIG_HOME/boveda/config.yaml` when `XDG_CONFIG_HOME` is set. Merge the
chosen profile's settings into any existing file and preserve other entries. Use the
saved profile name as the key and keep credentials in the auth profile.

```yaml
profiles:
  work:
    project: app
    env: development
```

Verify with `boveda --profile work secret list --json`, substituting the chosen
profile and adding an authorized `--path` if required by its policy. Clear conflicting
connection overrides for the verification command. Omit both
scope flags when verifying both defaults and leave secret values hidden. If the
user wants this profile selected by default, run `boveda auth profile use work --json`.
Profile selection follows `--profile`, `BOVEDA_PROFILE`, then the saved default.
Explicit `--project` and `--env` override their configured values independently.

## Orient first

Inspect the installed binary and active caller identity before mutating anything:

```sh
boveda version --json
boveda describe --json
boveda auth whoami --json
```

- Always pass `--json` for structured, deterministic output on `stdout`. Diagnostics and errors go strictly to `stderr`.
- Exit codes: `0` success, `1` runtime/API failure, `2` usage/flag error, `3` auth/permission denied, `4` not found.
- Connection flags / env: `--url` (`BOVEDA_URL`), `--token` (`BOVEDA_TOKEN`), `--token-file` (`BOVEDA_TOKEN_FILE`), `--profile` (`BOVEDA_PROFILE`).
- Admin operations (`project`, `env`, `identity`, `audit`, `admin`) require the private **Admin Listener** (`127.0.0.1:8444` via `tailscale serve` or SSH tunnel); the public Workload Listener returns `404` on `/v1/admin/*`.
- Avoid launching `boveda tui` from non-interactive agent shells; use the JSON subcommands instead.

## Secret hygiene rules (mandatory)

- **Never print or echo secret values** into chat replies, summaries, commit messages, or logs.
- **Inspect metadata first:** `boveda secret list --project <p> --env <e> --path </...> --json` returns names, versions, byte lengths, and SHA-256 digests without values. Never add `--reveal` unless the user explicitly asks to inspect a specific value.
- **Inject secrets into processes directly:** Prefer `boveda run --project <p> --env <e> --path </...> -- <command...>` instead of writing `.env` files to disk.
- **Write secret files safely:** When a tool requires a secret on disk (e.g. PEM key or config file), use `boveda secret get <name> --project <p> --env <e> --path </...> --out-file <path> --mode 0600` or `boveda export ... --out-file <path> --mode 0600`, and verify the path is gitignored before writing.
- **Set secrets safely:** Use `--from-file <path>` or `--stdin` instead of passing secret values in CLI argv (which leaks into `ps` and shell history).

## Interactive guided setup for OIDC & machine identities

Setting up a GitHub Actions OIDC identity or a scoped Universal Auth machine identity involves security-critical parameters (`network_scope`, allowed refs/environments, allow/deny path globs, TTLs). **Do not guess these silently.** Guide the user interactively with concise questions:

1. **Identity type & purpose:**
   - GitHub Actions OIDC (`auth_type: oidc`), generic OIDC, or Universal Auth (`auth_type: universal`) for a host/workstation/agent?
2. **Trust boundary (for GitHub OIDC):**
   - Which repository (`owner/repo`)?
   - Which protected GitHub environments (e.g. `production`, `infrastructure-plan`) and/or refs (e.g. `refs/heads/main`, tags)?
   - Confirm audience (defaults to `server.public_url`, e.g. `https://boveda.example.com`).
3. **Least-privilege path scope:**
   - Which projects and environments should it access?
   - Which path globs (`/**`, `/deploy/**`, `/client/**`) and actions (`list`, `read`, `write`, `delete`)?
   - Are there sensitive subtrees that must be explicitly denied (e.g. `deny` `/signing/**`, `/backups/**`)?
4. **Network scope & TTL:**
   - Default to `network_scope: private_only` for write-capable, CA/control, and tailnet-only identities.
   - Use `network_scope: any` **only** when external/cloud runners (e.g. Blacksmith or GitHub-hosted runners) must reach the public Workload Listener over HTTPS.
   - Confirm `token_ttl_seconds` and `max_ttl_seconds` (e.g. `900`/`7200` for brokers, `7200`/`7200` for long CI plans).

Then execute the **generate -> verify -> apply -> snippet** loop:

1. **Draft** a clean declarative YAML manifest (or `boveda identity create-github-oidc` command) and show the policy rules to the user.
2. **Apply** idempotently via stdin:
   ```sh
   boveda identity apply -f - <<'YAML'
   id: my-ci
   name: my-ci
   auth_type: oidc
   network_scope: any
   token_ttl_seconds: 7200
   max_ttl_seconds: 7200
   oidc:
     provider: github
     issuer: https://token.actions.githubusercontent.com
     audience: https://boveda.example.com
     subject: "repo:owner/repo:environment:*"
     claims:
       repository: ["owner/repo"]
       ref: ["refs/heads/main"]
       environment: ["production"]
   policies:
     - effect: allow
       projects: ["app"]
       environments: ["prod"]
       paths: ["/**"]
       actions: ["list", "read"]
   YAML
   ```
3. **Verify** with dry-run simulators before touching any workflow:
   ```sh
   # Positive + negative OIDC claim tests
   boveda identity oidc test my-ci \
     --claim iss=https://token.actions.githubusercontent.com \
     --claim aud=https://boveda.example.com \
     --claim sub=repo:owner/repo:environment:production \
     --claim repository=owner/repo \
     --claim ref=refs/heads/main \
     --claim environment=production --json

   # Positive + negative path policy checks
   boveda identity policy check my-ci --action read --project app --env prod --path /deploy/token --listener workload --json
   boveda identity policy check my-ci --action write --project app --env prod --path /deploy/token --listener workload --json
   ```
4. **Emit the workflow snippet** ready to paste into GitHub Actions:
   ```sh
   boveda identity snippet my-ci --format github-actions-curl
   ```

For Universal Auth identities, mint a client secret once with `boveda identity secret create <id> --description "<host>" --json` and instruct the user to place it directly into the host's `boveda agent` config or macOS Keychain rather than leaving it in chat or shell history.

## Common workflows

- **Browse folders & secret metadata:**
  ```sh
  boveda folder list --project <p> --env <e> --recursive --json
  boveda secret list --project <p> --env <e> --path </...> --json
  ```
- **Run a command with secrets injected into its environment:**
  ```sh
  boveda run --project <p> --env <e> --path /deploy -- ./deploy.sh
  ```
- **Export a folder to INI / dotenv / JSON / shell (with non-destructive merge):**
  ```sh
  boveda export --project app --env dev --path /client \
    --format ini --section app --merge-file config/app.local.cfg \
    --out-file config/app.local.cfg --mode 0600
  ```
- **Check version history or roll back a secret:**
  ```sh
  boveda secret versions <name> --project <p> --env <e> --path </...> --json
  boveda secret rollback <name> --project <p> --env <e> --path </...> --to-version 3 --json
  ```
- **Audit recent access or debug OIDC rejections:**
  ```sh
  boveda audit list --actor <id> --since 1h --json
  ```

## References

- [Command & Declarative YAML Reference](references/commands.md)
- [Security, Policy Patterns & Token Broker Guide](references/security.md)
- [Generic Infisical-to-Boveda Migration Playbook](references/infisical-migration.md)

To install, deploy, or stand up a new Boveda server rather than operate an existing one, use the **`setup-boveda`** skill instead.

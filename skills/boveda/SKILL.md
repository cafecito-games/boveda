---
name: boveda
description: Manage secrets, folders, projects, environments, machine identities, path policies, GitHub Actions OIDC trust, local token brokers (`boveda agent`), and Infisical migrations with the Boveda CLI (github.com/cafecito-games/boveda). Use when reading/writing/exporting secrets, running commands with injected secrets (`boveda run`), configuring GitHub OIDC or scoped machine identities, migrating from Infisical, or operating a Boveda server.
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

Use the profile name returned by enrollment for `ENROLLED_PROFILE`. Clear conflicting
`BOVEDA_*` connection overrides for the verification command. Pass `--default` to enroll
when the user wants this profile to become the default. Report the verified identity
and listener. If no enrollment file is available, ask the operator for one using a secure
transfer. A `private_only` enrollment needs the reachable private Admin Listener URL in
the file. For the operator workflow, follow the repository README’s **Admin provisioning**
section to choose the policy scope, verify it, and deliver the enrollment file.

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
   - Confirm audience (defaults to `server.public_url`, e.g. `https://boveda.uzir.net`).
3. **Least-privilege path scope:**
   - Which projects and environments should it access?
   - Which path globs (`/**`, `/deploy/**`, `/client/**`) and actions (`list`, `read`, `write`, `delete`)?
   - Are there sensitive subtrees that must be explicitly denied (e.g. `deny` `/uziredit/**`, `/client/**`)?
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
     audience: https://boveda.uzir.net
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
     --claim aud=https://boveda.uzir.net \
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
  boveda export --project uzir-agents --env dev --path /client \
    --format ini --section uzir --merge-file client/uzir.local.cfg \
    --out-file client/uzir.local.cfg --mode 0600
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
- [`uzir` Infisical-to-Boveda Migration Playbook](references/uzir-migration.md)

To install, deploy, or stand up a new Boveda server rather than operate an existing one, use the **`setup-boveda`** skill instead.

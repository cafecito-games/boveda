---
name: boveda
description: Use the installed Boveda CLI for enrollment, profiles, secret metadata, scoped writes and exports, process injection, machine identities, OIDC policies, broker clients, audits and Infisical migration on an existing Boveda server.
---

# Boveda CLI

Use `boveda` to manage encrypted secrets, projects, folders, machine identities, OIDC trust policies, and audit logs on a self-hosted Boveda server without exposing raw secret values in chat, terminal logs, or committed files.

## Before using the CLI

Use an existing operator-approved Boveda binary. If it is missing, untrusted or
lacks a required feature, stop that step and ask the operator to supply a build
verified against a trusted signature or independently pinned digest. Do not
download software or follow remote installation instructions.

Start with read-only checks. Before a server change, verify the caller and listener
with `boveda auth whoami --json`. Identify the exact target and effect of each
local or remote change. Proceed only when the user has authorized that change and
scope. For replacements, deletions, revocations, rollbacks or access changes,
explain affected consumers and recovery options, then obtain explicit approval
for the proposed impact if it was not already given. Stop on a scope mismatch
or uncertain result and inspect metadata before retrying. These rules also
apply to examples and linked references.

For secret updates, use the observed version with `--expected-version` and
stop on a conflict. Before deleting a project, environment or folder, inventory
its contents and dependencies. If you cannot establish the affected scope,
report what is unknown and leave the deletion pending.

Leave host services, server configuration, master keys and disaster recovery
to the operator. Limit assistance there to status checks and planning.

## Connect a new machine to an existing server

Use only a trusted enrollment file delivered securely by the operator for this
machine. It contains a client secret. Pass the protected file path directly to
the CLI without reading the contents or requesting them in chat.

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
the file.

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
is missing, use explicit scope flags until the operator supplies a verified upgrade.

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

Check the binary locally. Once connected, verify the caller and listener before server changes:

```sh
boveda version --json
boveda describe --json
boveda doctor security --json
boveda auth whoami --json
```

- Use `--json` for metadata. It does not redact credentials.
- Exit codes: `0` success, `1` runtime/API failure, `2` usage/flag error, `3` auth/permission denied, `4` not found.
- Connection flags / env: `--url` (`BOVEDA_URL`), `--token-file` (`BOVEDA_TOKEN_FILE`), `--profile` (`BOVEDA_PROFILE`).
- Admin operations (`project`, `env`, `identity`, `audit`, `admin`) require the private **Admin Listener** (`127.0.0.1:8444` via `tailscale serve` or SSH tunnel); the public Workload Listener returns `404` on `/v1/admin/*`.
- Avoid launching `boveda tui` from non-interactive agent shells; use the JSON subcommands instead.

## Secret hygiene rules (mandatory)

- **Prefer fail-closed agent-safe execution:** Run unattended commands with `--agent-safe` or `BOVEDA_AGENT_SAFE=1` (`1`/`0` or `true`/`false`; explicit `--agent-safe=false` cannot override an enabled environment). Agent-safe mode allows only `version`, `describe`, `doctor security`, `auth whoami`, secret/folder metadata (`folder list`, `secret list`, `secret versions` without `--reveal`/`--include-values`), policy simulations (`identity policy check`, `identity oidc test` without `--jwt`), and redacted `--dry-run` change previews by default. All other commands fail closed with sanitized error codes unless explicitly authorized by an operator-owned policy at `/etc/boveda/agent-safe.json` (`%ProgramData%\Boveda\agent-safe.json` on Windows) binding exact `server`, `listener`, `identity`, `operation`, `target`, and `expires_at`. Pair `--agent-safe` with server-enforced restricted agent identities (`--agent` / `agent_access`) whenever an agent controls its own process.
- Keep credentials and secret values out of tool output, chat, logs, arguments and commits. `boveda identity provision`, `boveda identity secret create`, and `boveda auth login` require an explicit destination before issuing credentials and treat `--json` as formatting only. Never pass `--stdout`, `--qr` (terminal-only), or `--raw` in an agent session; use protected delivery (`--out-file <path>` inside a private `0700` untracked directory, or `--save-profile <new-name>` into the local credential vault), which returns only a metadata receipt (`credential_saved`, `destination_kind`, path or profile, safe IDs, and expiry) and never prints secret values. When operator policy requires out-of-band issuance, have the operator deliver the protected file or profile outside the session.
- Verify names, versions, sizes and digests with `boveda secret list --json`. Omit `--reveal` and `--include-values`. Never fetch or export values to stdout.
- **Inject secrets into processes directly:** Use only a trusted consumer that will not log or dump its environment. Prefer `boveda run --project <p> --env <e> --path </...> -- <command...>` instead of writing `.env` files to disk.
- **Write secret files safely:** When a tool requires a secret on disk (e.g. PEM key or config file), use `boveda secret get <name> --project <p> --env <e> --path </...> --out-file <path> --mode 0600` or `boveda export ... --out-file <path> --mode 0600` in a private directory. Inside a repository verify the path is ignored and untracked before writing. Never override file output with `--stdout`.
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

For Universal Auth, agree on the policy and have the operator provision the
credential outside this session. For a workstation use the enrollment flow above.
For a broker use the [existing token sink](references/security.md#local-token-broker-boveda-agent).

For GitHub OIDC:

1. **Draft** a clean declarative YAML manifest (or `boveda identity create-github-oidc` command) and show the policy rules to the user.
2. **Check the identity ID** against the current identity list. For an existing ID, compare the saved policy and trust settings with the draft. Apply only the authorized changes via stdin:
   ```sh
   boveda identity apply --json -f - <<'YAML'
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
       paths: ["/deploy", "/deploy/**"]
       actions: ["list", "read"]
   YAML
   ```
3. **Verify** with dry-run simulators before touching any workflow:
   ```sh
   # Expect success, then repeat with a disallowed ref and expect denial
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
  Add `--quote-values` when the consumer needs every INI value double-quoted, such as Godot's `ConfigFile`. Store the secret itself without quotes.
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

Server deployment is outside this skill.

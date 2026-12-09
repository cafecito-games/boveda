# Boveda Security, Policy Patterns & Operations Guide

## Agent Secret Hygiene

1. **Never emit raw secret values** to chat responses, markdown summaries, git commits, or CI logs.
2. **Default to metadata-only listings:** Use `boveda secret list --json` to verify key presence, version numbers, byte lengths, and SHA-256 digests without requesting values.
3. **Avoid writing secrets to disk:** Use `boveda run --project <p> --env <e> --path </...> -- <cmd>` whenever the consumer accepts environment variables.
4. **Restrict permissions when writing files:** Always pass `--out-file <path> --mode 0600` and verify `git ls-files --error-unmatch <path>` fails (not tracked by git).
5. **Pass values via file or stdin, never argv:** Use `boveda secret set <name> --from-file <path>` or pipe via `--stdin` so values never appear in shell history or `ps`.
6. **Verify caller scope first:** Run `boveda auth whoami --json` before attempting writes, and run `boveda identity policy check` after changing any identity policy.
7. **Keep secret names usable as environment variables:** `boveda run` and `boveda export --format dotenv|shell` require names matching `[A-Za-z_][A-Za-z0-9_]*` and refuse loader or runtime control names (`LD_*`, `DYLD_*`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHONPATH`, `PATH`, and similar), because a principal who can write a secret would otherwise choose what an operator's child process loads. `--allow-unsafe-env-names` waives the deny list, never the syntax rule. Names that collide after `--prefix`, `--recursive`, or `--key-transform` are reported rather than silently collapsed; use `--format json` for names that are not valid identifiers.

## Network Scope: `private_only` vs `any`

| Scope | Allowed Listeners | When to Use |
|---|---|---|
| `private_only` (default) | Admin Listener only (Tailscale Serve / SSH tunnel / loopback) | All admin identities, write-capable operator/host identities (`app-operator-*`), CA/control-plane access, and tailnet-joined Linux agent boxes |
| `any` | Public Workload Listener (Caddy TLS 1.3) and Admin Listener | Read-only GitHub Actions OIDC identities used by ephemeral cloud runners (e.g. Blacksmith `infrastructure-plan.yml`) or off-tailnet workloads |

Keep `server.allow_admin_on_workload: false` and keep public DNS (e.g. `boveda.example.com`) **DNS-only** (no Cloudflare orange-cloud proxy) so TLS 1.3 terminates directly at Caddy on your VM.

## Least-Privilege Policy Patterns

### Read-Only CI with Backup-Folder Exclusions

Allow reads across an environment while carving out release-signing or backup-only folders:

```yaml
policies:
  - effect: allow
    projects: ["app"]
    environments: ["prod"]
    paths: ["/**"]
    actions: ["list", "read"]
  - effect: deny
    projects: ["app"]
    environments: ["prod"]
    paths: ["/signing/**", "/backups/**"]
    actions: ["*"]
```

### Single-Folder Read-Only Agent Identity

Limit an AI coding agent box strictly to non-production client config:

```yaml
network_scope: private_only
policies:
  - effect: allow
    projects: ["agent-config"]
    environments: ["dev"]
    paths: ["/client", "/client/**"]
    actions: ["list", "read"]
```

### Per-Host Identities for Surgical Revocation

Create one identity per machine (`app-operator-laptop`, `app-operator-server`, `agent-server`) instead of sharing one credential across hosts. If a single host is compromised or retired:

```sh
boveda identity revoke-tokens app-operator-server --json
boveda identity update app-operator-server --disabled=true --json
```

Revocation takes effect immediately on the next request because every API call verifies live identity state (`disabled`, `revoked_before`, and JTI revocations) in memory.

## Local Token Broker (`boveda agent`)

On shared or unattended Linux agent hosts, run `boveda agent` under a dedicated service user (`boveda-agent`) that exclusively owns the mode-`0400` Universal Auth files under `/etc/boveda/`. The systemd unit (`server/configs/systemd/boveda-agent@.service`) runs with:

- `User=boveda-agent`, `Group=<reader-group>` (e.g. `app-agents`)
- `RuntimeDirectory=boveda`, `RuntimeDirectoryMode=0750`, `RuntimeDirectoryPreserve=no`, `UMask=0027`
- `sink_path: /run/boveda/<profile>-token`, `sink_mode: 0640`

On macOS workstations and hosts, install the shipped system LaunchDaemon (`server/configs/launchd/games.cafecito.boveda-agent.plist`) under `/Library/LaunchDaemons/` (never `~/Library/LaunchAgents/`, which runs as the operator and provides no credential isolation) with:

- `0700 root:wheel` `/etc/boveda/` holding `0400 root:wheel` `client_id_file`, `client_secret_file`, and `agent-<profile>.yaml`
- Root-owned `/usr/local/bin/boveda` (`0755 root:wheel`, not user-writable `/opt/homebrew/bin/boveda`)
- `GroupName=boveda-readers` and `Umask=23` (`0027`), exposing `/var/run/boveda/<profile>-token` (`0640 root:boveda-readers`) to members of the reader group
- Note that macOS has no `tmpfs`: `boveda agent` inspects and logs the sink backing filesystem at startup (warning when on persistent APFS/HFS+, or reporting volatile storage when backed by an optional `hdiutil` RAM disk; see `server/configs/launchd/README.md`)

Consumers export `BOVEDA_TOKEN_FILE=/run/boveda/<profile>-token` (or `/var/run/boveda/<profile>-token` on macOS — a path, not a token value) or repoint an existing CLI profile with `boveda auth profile set <name> --token-file <sink-path> --json` (which clears any previously stored `client_id`/`client_secret` while preserving the profile's URL and default status). Verify with `boveda auth profile list --json` that `has_client_secret` and `warnings` are absent. Processes running as the operator/agent user can read only a short-lived rotating token — never the long-lived client secret — and deleting any legacy secret-manager credential files completes the boundary.

Because `boveda-agent@.service` enforces `ProtectHome=yes`, the `ExecStart` binary (and any symlink target) must live outside `/home`, `/root`, and `/run/user`. On hosts where `boveda` is installed via Linuxbrew (`/home/linuxbrew/.linuxbrew/bin/boveda`), install the shipped drop-in at `server/configs/systemd/boveda-agent@.service.d/linuxbrew.conf` (`ProtectHome=tmpfs` + `BindReadOnlyPaths=/home/linuxbrew/.linuxbrew`) or copy a root-owned binary outside `/home` (see `server/configs/systemd/README.md`).

## Master Key (KEK) Backup, Rekey & Disaster Recovery

- **Audit archives:** Archived audit batches are encrypted and authenticated under a dedicated audit DEK held in `vault/meta/keyring.enc`, with the archive's object key and format version bound as additional authenticated data. Object-store compromise therefore exposes no actor identities, secret paths, actions, source addresses, or outcomes, and an archive cannot be modified, forged, or re-filed under another object key or date prefix without failing authentication on read. The audit DEK is excluded from `rekey --rewrap-all` because archives are immutable and never re-encrypted; a KEK rotation re-wraps it along with the rest of the keyring. Deletion resistance is an operational control: enable S3 Object Lock or equivalent WORM retention on the audit prefix, since encryption cannot prevent an attacker with write access from removing objects. Archives written before this change remain readable as plaintext, identified by their `.jsonl.zst` suffix; sealed archives use `.jsonl.zst.enc`. The keyring records the day sealing began, and an unsealed archive dated on or after that day is refused, so the compatibility path cannot be used to forge recent history. It does leave one residue: an actor with write access to the audit prefix can still inject plaintext dated *before* the cutover, because that is indistinguishable from genuine pre-upgrade history, and a genuine plaintext archive written on the cutover day itself is refused along with the forgeries. If you have no pre-upgrade history to preserve, or it has aged out of your retention window, there is nothing left to accept: archive the old objects elsewhere and delete them from the prefix, and every remaining archive is authenticated.
- **Offline KEK backup:** Every S3 object is envelope-encrypted (`KEK -> Project DEK -> XChaCha20-Poly1305` with canonical path AAD). Back up `/etc/boveda/master.kek` offline immediately after `boveda init`; losing the KEK makes all S3 ciphertext unrecoverable.
- **S3 Bucket Versioning:** Always enable Bucket Versioning on the backing S3 bucket for immutable per-object recovery.
- **KEK rotation:** Rotate the Master Key with `boveda admin rekey --new-kek-file <path> --new-kek-id kek-v2` (add `--rewrap-all` to rotate project DEKs and re-encrypt all secret objects as well), then update `/etc/boveda/master.kek` and `kek_id` in `boveda.yaml`.
- **Key generation retention:** A rekey with `--rewrap-all`, and a restore, keep the superseded DEK generation in the keyring until every object has been re-encrypted, so an interrupted run leaves a readable mixture rather than objects no key opens. Retention is bounded, and the bound is never met by discarding a key: re-running `rekey --rewrap-all` while a rewrap is pending finishes that rewrap instead of starting another rotation, and a restore that would need to retain more generations than the bound allows fails before touching the store, telling you to complete the pending operation first. Retained keys are dropped only after every object in the store has been read back and proved decryptable under the active keys alone; an object that still needs a superseded key, or one of a kind the rewrap does not recognize, fails the operation with the retained keys left in place, so the vault stays openable and the operation can be re-run. A `rekey --rewrap-all` that finds a pending rewrap finishes it first and then performs the rotation you asked for, so the operation never reports success without having rotated.
- **Interrupted rekey or restore:** Both operations persist their new key material as a single committing write before touching any object, and the persisted keyring retains the superseded data keys. A run that fails partway therefore leaves the vault fully readable and openable, with a mixture of key generations in the store; re-run the same command with the same inputs to finish. `rekey --rewrap-all` is value-preserving and idempotent. An interrupted `restore` may still expose records the snapshot does not contain until it is re-run to completion, because stale objects are pruned only after the snapshot's objects are written. Retained keys are dropped automatically once a run completes.
- **Portable encrypted backup:** Run `boveda admin backup --out-file boveda-backup.enc` on the Admin Listener for offline DR snapshots, and test recovery with `boveda admin restore`.
- **Remove bootstrap token:** Once permanent admin identities exist, delete `BOVEDA_BOOTSTRAP_ADMIN_TOKEN` from `/etc/boveda/boveda.env` and restart `boveda.service`.

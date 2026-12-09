# Hardened macOS `launchd` Daemon for `boveda agent`

This directory ships the macOS system LaunchDaemon plist for the Boveda local token broker (`boveda agent`):

- [`games.cafecito.boveda-agent.plist`](games.cafecito.boveda-agent.plist) — installs under `/Library/LaunchDaemons/` (`root:wheel`, mode `0644`), isolating long-lived Universal Auth credentials from the operator's login session while exposing only a rotating, short-lived bearer token to an explicit reader group.

## Why `/Library/LaunchDaemons` (and NOT `~/Library/LaunchAgents`)

On Linux, [`boveda-agent@.service`](../systemd/boveda-agent@.service) runs under a dedicated `boveda-agent` system user with a consumer reader group (`drwxr-x--- boveda-agent <reader-group>` on `/run/boveda/`), so the operator's own processes can read the rotating token sink but cannot list or open `client_secret_file`.

On macOS, **one word in the plist path produces opposite security properties**:

| Location | `launchd` domain | Runs as | Credential isolation |
| --- | --- | --- | --- |
| `/Library/LaunchDaemons/` **(correct)** | `system` (starts at boot) | `root` (`GroupName=boveda-readers`) | **Isolated:** `/etc/boveda/` (`0700 root:wheel`) and `client_secret_file` (`0400 root:wheel`) are inaccessible to the operator and to all processes running as the operator. |
| `~/Library/LaunchAgents/` **(do NOT use for `boveda agent`)** | `gui/<uid>` (runs on login) | The operator's own UID | **None:** `client_secret_file` must be readable by the operator's UID, so every shell, AI coding agent, build tool, and editor plugin can read the long-lived client secret directly. |

Always install `boveda agent` as a **LaunchDaemon** under `/Library/LaunchDaemons/`.

## Binary trust boundary (Homebrew vs `/usr/local/bin/boveda`)

On Apple Silicon Macs, Homebrew installs binaries under `/opt/homebrew/bin/boveda` owned by the non-root operator user (`<user>:admin`). **Never point a root LaunchDaemon at a user-writable binary**: any process running as the operator could overwrite `/opt/homebrew/bin/boveda`, escalating to `root` and stealing `client_secret_file` on the next restart.

Instead, install a strictly `root:wheel`-owned copy at `/usr/local/bin/boveda` (or install the release archive directly to `/usr/local/bin/boveda`):

```sh
BOVEDA_REAL=$(readlink -f "$(command -v boveda)")
sudo install -d -o root -g wheel -m 0755 /usr/local/bin
sudo install -m 0755 -o root -g wheel "$BOVEDA_REAL" /usr/local/bin/boveda
```

**Upgrade drift note:** after running `brew upgrade boveda`, re-run the `sudo install` command above and restart the daemon (`sudo launchctl kickstart -k system/games.cafecito.boveda-agent`). Compare `boveda version` vs `/usr/local/bin/boveda version` to check for drift.

## Setup

### 1. Create the consumer reader group

Create a dedicated group for local users allowed to read the short-lived token sink (mirroring Linux `Group=<reader-group>`), and add your operator account:

```sh
sudo dseditgroup -o create boveda-readers
sudo dseditgroup -o edit -a "$USER" -t user boveda-readers
```

Verify membership (start a new login shell or log out and back in for existing sessions to pick up the new supplementary group):

```sh
dseditgroup -o checkmember -m "$USER" boveda-readers
```

### 2. Lock down credentials and agent config under `/etc/boveda`

Keep `/etc/boveda` unreadable and unlistable by non-root users (`0700 root:wheel`), with `0400 root:wheel` credential files:

```sh
sudo install -d -o root -g wheel -m 0700 /etc/boveda

# Populate Universal Auth credentials without echoing them to shell history.
# Replace <client-id> and <client-secret> or write them from an enrollment file.
sudo install -m 0400 -o root -g wheel /dev/null /etc/boveda/app.client-id
sudo install -m 0400 -o root -g wheel /dev/null /etc/boveda/app.client-secret
```

Create `/etc/boveda/agent-app.yaml` (`0400 root:wheel`):

```sh
sudo tee /etc/boveda/agent-app.yaml >/dev/null <<'EOF'
url: "https://boveda-admin.tailnet.ts.net"
client_id_file: "/etc/boveda/app.client-id"
client_secret_file: "/etc/boveda/app.client-secret"
sink_path: "/var/run/boveda/app-token"
sink_mode: 0640
renew_ratio: 0.7
retry_interval: 5s
request_timeout: 15s
log_level: "info"
log_format: "json"
EOF
sudo chown root:wheel /etc/boveda/agent-app.yaml
sudo chmod 0400 /etc/boveda/agent-app.yaml
```

Pre-create `/var/run/boveda` with `root:boveda-readers` (`0750`) before running a one-shot test as `root`:

```sh
sudo install -d -o root -g boveda-readers -m 0750 /var/run/boveda
sudo /usr/local/bin/boveda agent --config /etc/boveda/agent-app.yaml --once --json
```

> **macOS group inheritance note:** On macOS (BSD filesystem semantics), newly created directories and files inherit their parent directory's GID (`/var/run` is `root:wheel`), not the process's effective GID. Pre-creating `/var/run/boveda` as `root:boveda-readers` ensures `sudo ... --once` writes a `boveda-readers`-readable token immediately. When running under `/Library/LaunchDaemons/games.cafecito.boveda-agent.plist` (`UserName=root`, `GroupName=boveda-readers`), `boveda agent` aligns newly created sink directories and token files to its effective group (`boveda-readers`) so `/var/run/boveda` stays readable by `boveda-readers` even after macOS clears `/var/run` on reboot, while leaving any pre-existing directory's ownership untouched (and warning if its group differs from `boveda-readers`).

### 3. Install and bootstrap the LaunchDaemon

Install the shipped plist to `/Library/LaunchDaemons/` (`root:wheel`, `0644`), validate its XML syntax with `plutil`, and bootstrap it into the `system` domain:

```sh
sudo install -m 0644 -o root -g wheel \
  server/configs/launchd/games.cafecito.boveda-agent.plist \
  /Library/LaunchDaemons/games.cafecito.boveda-agent.plist

plutil -lint /Library/LaunchDaemons/games.cafecito.boveda-agent.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/games.cafecito.boveda-agent.plist
```

### 4. Verify isolation and startup logs

```sh
# Confirm the daemon is running in the system domain
sudo launchctl print system/games.cafecito.boveda-agent | head -n 30

# Confirm startup logs (includes backing filesystem report)
tail -n 30 /var/log/boveda-agent.log

# Confirm the operator can read the rotating token sink (owned by root:boveda-readers)
# and cannot list or read /etc/boveda
ls -ld /var/run/boveda /var/run/boveda/app-token
test -r /var/run/boveda/app-token && echo "sink readable by $USER"
ls /etc/boveda 2>&1 || true   # expected: Permission denied
```

Point consumers at the rotating token sink (never the long-lived client secret):

```sh
export BOVEDA_TOKEN_FILE=/var/run/boveda/app-token
# Or repoint an existing CLI profile (clears any stored client_id/client_secret):
boveda auth profile set app --token-file /var/run/boveda/app-token --json
boveda auth whoami --json
```

### Multiple profiles

To run multiple broker profiles on the same Mac, copy the plist to `/Library/LaunchDaemons/games.cafecito.boveda-agent.<profile>.plist` and give each copy a unique `Label` (`games.cafecito.boveda-agent.<profile>`), `--config /etc/boveda/agent-<profile>.yaml`, and log file path.

### Reload, restart, and uninstall

```sh
# Restart after updating /usr/local/bin/boveda or /etc/boveda/agent-app.yaml
sudo launchctl kickstart -k system/games.cafecito.boveda-agent

# Reload after editing the plist
sudo launchctl bootout system/games.cafecito.boveda-agent
sudo launchctl bootstrap system /Library/LaunchDaemons/games.cafecito.boveda-agent.plist

# Stop and remove completely
sudo launchctl bootout system/games.cafecito.boveda-agent
sudo rm -f /Library/LaunchDaemons/games.cafecito.boveda-agent.plist
```

## Sink backing storage on macOS (persistent disk vs optional `hdiutil` RAM disk)

**macOS has no `tmpfs`.** By default, `/var/run/boveda/app-token` resides on your persistent APFS disk. While macOS clears `/var/run` on reboot and a short-lived rotating bearer token is far lower risk than a persisted long-lived `client_secret`, a file on ordinary disk can still survive an abrupt crash and — if placed outside `/var/run` — may be included in Time Machine backups or Spotlight indexing.

At startup, `boveda agent` inspects `sink_path` and logs its backing filesystem:

- On persistent APFS/HFS+, it emits a `WARN` log noting that the sink is on persistent disk (`storage_class=persistent`, `volatile=false`).
- On a RAM disk created with `hdiutil`, it detects the `ram://` backing device and emits an `INFO` log (`storage_class=volatile`, `volatile=true`, `filesystem="hfs (ram disk)"` or `"apfs (ram disk)"`).

### Optional: Back `/var/run/boveda` with a memory-only RAM disk (`hdiutil`)

If you want volatile, memory-only token storage on macOS (excluded from Finder, Time Machine, and Spotlight), attach an 8 MiB RAM disk (`16384` 512-byte sectors) and mount it at `/var/run/boveda` with `nobrowse,noatime,nodev,nosuid`:

```sh
RAM_DEV=$(sudo hdiutil attach -nomount ram://16384 | tr -d '[:space:]')
sudo newfs_hfs -v BovedaRAM "$RAM_DEV"
sudo install -d -o root -g boveda-readers -m 0750 /var/run/boveda
sudo mount -t hfs -o nobrowse,noatime,nodev,nosuid "$RAM_DEV" /var/run/boveda
sudo chown root:boveda-readers /var/run/boveda
sudo chmod 0750 /var/run/boveda
```

Because RAM disks disappear on reboot, you can recreate the RAM disk automatically before `boveda agent` starts by wrapping `ProgramArguments` with a root-owned script (`/usr/local/libexec/boveda-agent-ramdisk`, mode `0755`, owner `root:wheel`):

```sh
#!/bin/sh
set -eu

SINK_DIR="/var/run/boveda"
READER_GROUP="boveda-readers"
RAM_SECTORS="16384" # 8 MiB (512-byte sectors)

mkdir -p "$SINK_DIR"

# Mount a fresh RAM disk if $SINK_DIR is not already mounted.
if ! /sbin/mount | grep -Fq " on /private/var/run/boveda "; then
  RAM_DEV=$(/usr/bin/hdiutil attach -nomount "ram://${RAM_SECTORS}" | tr -d '[:space:]')
  if ! /sbin/newfs_hfs -v BovedaRAM "$RAM_DEV" >/dev/null || \
     ! /sbin/mount -t hfs -o nobrowse,noatime,nodev,nosuid "$RAM_DEV" "$SINK_DIR"; then
    /usr/bin/hdiutil detach -force "$RAM_DEV" >/dev/null 2>&1 || true
    exit 1
  fi
fi

chown "root:${READER_GROUP}" "$SINK_DIR"
chmod 0750 "$SINK_DIR"

exec /usr/local/bin/boveda agent --config /etc/boveda/agent-app.yaml
```

Update `ProgramArguments` in `/Library/LaunchDaemons/games.cafecito.boveda-agent.plist` to `["/usr/local/libexec/boveda-agent-ramdisk"]`, reload the daemon with `launchctl bootout` + `launchctl bootstrap`, and verify in `/var/log/boveda-agent.log` that `boveda agent` reports `storage_class=volatile` and `volatile=true`.

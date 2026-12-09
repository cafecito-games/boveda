# Keeping Boveda running

Pick the section matching your install route. All three set a stop timeout above Boveda's
**15-second** `shutdown_timeout`, during which the server drains HTTP requests and flushes buffered
audit batches to S3. Cutting shutdown short can `SIGKILL` mid-flush and silently drop the newest
audit events.

## systemd (Linux)

### 1. Check where `boveda` resolves before writing units

Both shipped systemd units (`boveda.service` and `boveda-agent@.service`) set `ProtectHome=yes`,
which makes `/home`, `/root`, and `/run/user` inaccessible inside the service's mount namespace.
Pointing `ExecStart` at a binary under `/home` — or symlinking `/usr/local/bin/boveda` to a target
under `/home` — fails at startup with `203/EXEC` (`No such file or directory`).

Always inspect both the command path and its resolved symlink target before installing or enabling
either unit:

```sh
BOVEDA_BIN=$(command -v boveda)
BOVEDA_REAL=$(readlink -f "$BOVEDA_BIN")
printf 'binary=%s\nresolved=%s\n' "$BOVEDA_BIN" "$BOVEDA_REAL"
```

Handle what you find:

- **Outside `/home`, `/root`, and `/run/user`** (both `$BOVEDA_BIN` and `$BOVEDA_REAL`, e.g.
  `/usr/local/bin/boveda` from the release archive): keep `ProtectHome=yes` and the default
  `ExecStart=/usr/local/bin/boveda ...` untouched.
- **Under `/home/linuxbrew/.linuxbrew` (or `$(brew --prefix)` under `/home`)**: pick one of the
  two Linuxbrew options below (ask the user which they prefer if not already clear).
- **Any other path under `/home`, `/root`, or `/run/user`** (for example, `go install` under
  `/home/<user>/go/bin/boveda`, `~/.local/bin/boveda`, or `/root/go/bin/boveda`): do **not**
  bind-mount a personal home directory into a system service. Use Option B below to install a
  root-owned copy to `/usr/local/bin/boveda` (or switch to the release archive) so
  `ProtectHome=yes` stays intact, and remind the user to re-copy and restart after future rebuilds.

**Option A — Linuxbrew systemd drop-in (recommended for `brew upgrade` parity):** keep
`ProtectHome=yes` in the base unit and install [`boveda.service.d/linuxbrew.conf`][boveda-linuxbrew-dropin]
and/or [`boveda-agent@.service.d/linuxbrew.conf`][agent-linuxbrew-dropin]. Each drop-in sets
`ProtectHome=tmpfs`, bind-mounts only the Linuxbrew prefix read-only (`BindReadOnlyPaths=`), and
clears + replaces `ExecStart=`. User home directories, `/root`, and `/run/user` stay hidden on
empty read-only tmpfs mounts while the binary and its Caskroom/Cellar symlink targets remain
reachable across `brew upgrade`:

```sh
# For boveda.service:
sudo install -d -m 0755 /etc/systemd/system/boveda.service.d
sudo tee /etc/systemd/system/boveda.service.d/linuxbrew.conf >/dev/null <<'EOF'
[Service]
ProtectHome=tmpfs
BindReadOnlyPaths=/home/linuxbrew/.linuxbrew
ExecStart=
ExecStart=/home/linuxbrew/.linuxbrew/bin/boveda serve --config /etc/boveda/boveda.yaml
EOF
sudo chmod 0644 /etc/systemd/system/boveda.service.d/linuxbrew.conf

# For boveda-agent@.service (applies to every boveda-agent@<profile> instance):
sudo install -d -m 0755 /etc/systemd/system/boveda-agent@.service.d
sudo tee /etc/systemd/system/boveda-agent@.service.d/linuxbrew.conf >/dev/null <<'EOF'
[Service]
ProtectHome=tmpfs
BindReadOnlyPaths=/home/linuxbrew/.linuxbrew
ExecStart=
ExecStart=/home/linuxbrew/.linuxbrew/bin/boveda agent --config /etc/boveda/agent-%i.yaml
EOF
sudo chmod 0644 /etc/systemd/system/boveda-agent@.service.d/linuxbrew.conf
```

Run `sudo systemctl daemon-reload` after writing a drop-in (or copy the shipped files directly from
`server/configs/systemd/` if working from a repo checkout). If `brew --prefix` is at a non-default
path under `/home`, adjust both `BindReadOnlyPaths=` and `ExecStart=` to match `$(brew --prefix)`.
Note that any user with write access to the Homebrew prefix can replace the binary executed on the
next restart; use Option B if you require a strictly root-owned binary.

**Option B — Root-owned copy outside `/home` (strictest `ProtectHome=yes`):** keep the base unit
unmodified and install a root-owned copy at `/usr/local/bin/boveda`:

```sh
sudo install -m 0755 -o root -g root "$BOVEDA_REAL" /usr/local/bin/boveda
```

**Flag upgrade drift explicitly to the user:** `brew upgrade boveda` updates
`/home/linuxbrew/.linuxbrew/bin/boveda` but leaves `/usr/local/bin/boveda` at the old version until
they re-run the `install` command above and restart the service. Compare `boveda version` vs
`/usr/local/bin/boveda version` to detect drift.

See [`server/configs/systemd/README.md`][systemd-readme] for the full reference.

### 2. Create the service user and install `boveda.service`

Create a dedicated system user and lock down `/etc/boveda`:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin boveda
sudo install -d -o root -g boveda -m 0750 /etc/boveda
sudo chown root:boveda /etc/boveda/boveda.yaml && sudo chmod 0640 /etc/boveda/boveda.yaml
sudo chown root:root /etc/boveda/boveda.env && sudo chmod 0600 /etc/boveda/boveda.env
sudo chown root:root /etc/boveda/master.kek && sudo chmod 0400 /etc/boveda/master.kek

# Only needed if using storage.driver: "file"
sudo install -d -o boveda -g boveda -m 0750 /var/lib/boveda
```

Start from [`server/configs/systemd/boveda.service`][boveda-service] and place it at
`/etc/systemd/system/boveda.service` (raising `TimeoutStopSec` to `30s` so it safely exceeds the
15s graceful drain):

```ini
[Unit]
Description=Boveda Secret Manager Server
Documentation=https://github.com/cafecito-games/boveda
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=boveda
Group=boveda
EnvironmentFile=/etc/boveda/boveda.env

# Loads root-owned 0400 /etc/boveda/master.kek into /run/credentials/boveda.service/master.kek.
# Set `kek_file: "/run/credentials/boveda.service/master.kek"` in boveda.yaml, OR
# chown /etc/boveda/master.kek to boveda:boveda (mode 0400) and remove LoadCredential.
LoadCredential=master.kek:/etc/boveda/master.kek

# ExecStart (and any symlink target) must live outside /home, /root, and /run/user
# while ProtectHome=yes is set; Linuxbrew installs need boveda.service.d/linuxbrew.conf
# or a root-owned copy at /usr/local/bin/boveda.
ExecStart=/usr/local/bin/boveda serve --config /etc/boveda/boveda.yaml
Restart=on-failure
RestartSec=5s

# Must exceed server.shutdown_timeout (15s) so audit batches flush cleanly.
TimeoutStopSec=30s
KillSignal=SIGTERM

NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077

ReadOnlyPaths=/etc/boveda
# Uncomment if using storage.driver: "file":
# ReadWritePaths=/var/lib/boveda
# Uncomment if auth.tailscale_whois.enabled is true:
# ReadOnlyPaths=/var/run/tailscale

[Install]
WantedBy=multi-user.target
```

Watch three systemd-specific traps:

- **`ProtectHome=yes` with binaries under `/home`, `/root`, or `/run/user`:** if `boveda` (or its
  symlink target) lives under `/home/linuxbrew/.linuxbrew` or a user home directory, systemd fails
  with `203/EXEC` (`No such file or directory`). Apply `boveda.service.d/linuxbrew.conf` (for
  Linuxbrew) or copy the resolved binary to `/usr/local/bin/boveda` as shown in Step 1 above.
- **`LoadCredential` path:** if you keep `LoadCredential=master.kek:/etc/boveda/master.kek` with
  root-owned `0400` `/etc/boveda/master.kek`, point `storage.kek_file` in `boveda.yaml` at
  `/run/credentials/boveda.service/master.kek` — otherwise the `boveda` user gets `permission denied`
  reading `/etc/boveda/master.kek`.
- **`ProtectSystem=strict`:** makes the whole filesystem read-only. If using `driver: "file"`,
  uncomment `ReadWritePaths=/var/lib/boveda` (matching `storage.file_dir`).

Enable and start Boveda (and Caddy if serving public HTTPS on `:443 -> 127.0.0.1:8443`):

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boveda
systemctl status boveda
journalctl -u boveda -n 50 --no-pager

# If running Caddy for the public Workload Listener:
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl enable --now caddy && sudo systemctl reload caddy
```

### Optional: `boveda agent` systemd template (`boveda-agent@.service`)

On Linux hosts running the local token broker, first run the `readlink -f "$(command -v boveda)"`
check from Step 1 above — `boveda-agent@.service` also sets `ProtectHome=yes`, so Linuxbrew
installs need [`boveda-agent@.service.d/linuxbrew.conf`][agent-linuxbrew-dropin] (or a root-owned
copy at `/usr/local/bin/boveda`) before enabling an instance.

Install [`server/configs/systemd/boveda-agent@.service`][agent-service] at
`/etc/systemd/system/boveda-agent@.service`:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin boveda-agent
sudo groupadd -f boveda-readers      # add authorized consumer users to this group
sudo chown boveda-agent:boveda-agent /etc/boveda/app.client-id /etc/boveda/app.client-secret
sudo chmod 0400 /etc/boveda/app.client-id /etc/boveda/app.client-secret
sudo chown root:boveda-agent /etc/boveda/agent-app.yaml && sudo chmod 0440 /etc/boveda/agent-app.yaml
```

Set `Group=` in `boveda-agent@.service` to your consumer reader group (e.g., `boveda-readers` or
`app-agents`) so `RuntimeDirectory=boveda` (`/run/boveda`, tmpfs, mode `0750`) lets readers open
the `0640` token sink while keeping `/etc/boveda/*.client-secret` completely unreadable to them:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boveda-agent@app
journalctl -u boveda-agent@app -n 30 --no-pager
```

## launchd (macOS)

`launchd` has no `EnvironmentFile`. Wrap `boveda serve` in a tiny script that sources one `0600`
env file so secrets never sit inside the plist.

`~/.local/bin/boveda-serve`:

```sh
#!/bin/sh
set -eu
set -a
. "$HOME/.config/boveda/env"
set +a
exec /opt/homebrew/bin/boveda serve --config "$HOME/.config/boveda/boveda.yaml"
```

```sh
chmod 0755 ~/.local/bin/boveda-serve
chmod 0600 ~/.config/boveda/env
chmod 0400 ~/.config/boveda/master.kek
```

Resolve the actual binary path with `command -v boveda` — Homebrew installs to `/opt/homebrew/bin`
on Apple silicon and `/usr/local/bin` on Intel, and `launchd` starts with a minimal `PATH`.

`~/Library/LaunchAgents/games.cafecito.boveda.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>games.cafecito.boveda</string>
  <key>ProgramArguments</key>
  <array><string>/Users/YOU/.local/bin/boveda-serve</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict><key>SuccessfulExit</key><false/></dict>
  <key>ExitTimeOut</key><integer>30</integer>
  <key>StandardOutPath</key><string>/Users/YOU/Library/Logs/boveda.log</string>
  <key>StandardErrorPath</key><string>/Users/YOU/Library/Logs/boveda.log</string>
</dict>
</plist>
```

`ProgramArguments` does not expand `~` or `$HOME`; write absolute paths.

```sh
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/games.cafecito.boveda.plist
launchctl print gui/$(id -u)/games.cafecito.boveda | head -20
tail -f ~/Library/Logs/boveda.log
```

To reload after editing: `launchctl bootout gui/$(id -u)/games.cafecito.boveda`, then bootstrap
again. A **LaunchAgent runs only while the user is logged in**; for an unattended Mac server across
reboots, install a LaunchDaemon under `/Library/LaunchDaemons` (`root:wheel`, mode `0644`).

### Optional: `boveda agent` LaunchDaemon (`/Library/LaunchDaemons`)

Do **not** run `boveda agent` as a user `~/Library/LaunchAgents` plist — a LaunchAgent runs as the
operator's own UID, so `client_secret_file` remains readable by every process the operator runs and
provides zero credential isolation.

Instead, install the shipped system LaunchDaemon
[`server/configs/launchd/games.cafecito.boveda-agent.plist`][launchd-agent] into
`/Library/LaunchDaemons/` (`root:wheel`, mode `0644`) with a strictly `root:wheel`-owned binary at
`/usr/local/bin/boveda` (never point a root LaunchDaemon at user-writable `/opt/homebrew/bin/boveda`):

```sh
sudo dseditgroup -o create boveda-readers
sudo dseditgroup -o edit -a "$USER" -t user boveda-readers

BOVEDA_REAL=$(readlink -f "$(command -v boveda)")
sudo install -m 0755 -o root -g wheel "$BOVEDA_REAL" /usr/local/bin/boveda

sudo install -d -o root -g wheel -m 0700 /etc/boveda
sudo install -d -o root -g boveda-readers -m 0750 /var/run/boveda
# Place 0400 root:wheel app.client-id, app.client-secret, and agent-app.yaml (sink_path: /var/run/boveda/app-token)

sudo install -m 0644 -o root -g wheel \
  server/configs/launchd/games.cafecito.boveda-agent.plist \
  /Library/LaunchDaemons/games.cafecito.boveda-agent.plist
plutil -lint /Library/LaunchDaemons/games.cafecito.boveda-agent.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/games.cafecito.boveda-agent.plist
tail -n 30 /var/log/boveda-agent.log
```

Because macOS has no `tmpfs`, `/var/run/boveda/app-token` lives on persistent APFS disk unless
mounted on a RAM disk created with `hdiutil attach -nomount ram://<blocks>`; `boveda agent` logs
the sink's backing filesystem at startup so you can confirm which mode you are running in. See
[`server/configs/launchd/README.md`][launchd-readme] for complete setup, RAM disk wrapper, and
upgrade-drift steps.

## Docker / `docker compose`

Prefer the repository's [`docker-compose.yaml`][compose] + [`server/configs/container.yaml`][container]
over a hand-written `docker run` — it already sets `:8443`/`:8444`, loopback-only admin port
binding, and `stop_grace_period: 30s`:

```sh
curl -fsSLO https://raw.githubusercontent.com/cafecito-games/boveda/main/docker-compose.yaml
curl -fsSLo boveda.yaml https://raw.githubusercontent.com/cafecito-games/boveda/main/server/configs/container.yaml
# Generate master.kek (0400, uid 65532) or set BOVEDA_KEK in .env (0600) alongside S3/bootstrap vars
docker compose up -d
docker compose logs -f
```

Check these four guardrails in any Compose file or `docker run` invocation:

```sh
docker run -d --name boveda --restart unless-stopped \
  -p 127.0.0.1:8443:8443 \
  -p 127.0.0.1:8444:8444 \
  -v /etc/boveda/boveda.yaml:/etc/boveda/boveda.yaml:ro \
  -v /etc/boveda/master.kek:/etc/boveda/master.kek:ro \
  --env-file /etc/boveda/boveda.env \
  --stop-timeout 30 \
  ghcr.io/cafecito-games/boveda:vX.Y.Z \
  serve --config /etc/boveda/boveda.yaml
```

- **Never publish `:8444` on `0.0.0.0`:** always bind `-p 127.0.0.1:8444:8444` (or your Tailscale
  interface IP) so the Admin Listener stays private. Pair `127.0.0.1:8443` with host Caddy, or
  bind `:8443` on your proxy network.
- **Container listen addresses:** `boveda.yaml` inside Docker must use `workload_listen: ":8443"`
  and `admin_listen: ":8444"`, not `127.0.0.1:...`.
- **Nonroot uid `65532` ownership:** `/etc/boveda/master.kek` (and any bind-mounted `file_dir`)
  must be readable by uid `65532` — or pass the KEK via `BOVEDA_KEK` (`kek_env: "BOVEDA_KEK"`) /
  Docker secret. If using `driver: "file"`, mount a named volume (`-v boveda-data:/var/lib/boveda`)
  so container replacement does not orphan the vault.
- **Stop timeout >= 30s:** set `--stop-timeout 30` / `stop_grace_period: 30s` (above the 15s
  graceful drain + audit flush).

Because the image is distroless, probe readiness externally from the host or orchestrator via
`GET http://127.0.0.1:8444/v1/readyz` rather than a `docker exec` healthcheck.

## Backups and disaster recovery

1. **Master Key (KEK):** keep an offline backup of `master.kek` before writing secrets. Rotate with
   `boveda admin rekey --new-kek-file <path> --new-kek-id kek-v2` (add `--rewrap-all` to rotate
   project DEKs too).
2. **S3 Bucket Versioning:** leave enabled on the backing bucket so every object write and delete
   retains immutable S3 versions.
3. **Portable encrypted snapshot:** take periodic offline snapshots from the Admin Listener:
   ```sh
   boveda admin backup --out-file boveda-backup.enc
   ```
   Test restoration against a scratch instance with `boveda admin restore` before you ever need it.

[boveda-service]: https://github.com/cafecito-games/boveda/blob/main/server/configs/systemd/boveda.service
[boveda-linuxbrew-dropin]: https://github.com/cafecito-games/boveda/blob/main/server/configs/systemd/boveda.service.d/linuxbrew.conf
[agent-service]: https://github.com/cafecito-games/boveda/blob/main/server/configs/systemd/boveda-agent@.service
[agent-linuxbrew-dropin]: https://github.com/cafecito-games/boveda/blob/main/server/configs/systemd/boveda-agent@.service.d/linuxbrew.conf
[systemd-readme]: https://github.com/cafecito-games/boveda/blob/main/server/configs/systemd/README.md
[launchd-agent]: https://github.com/cafecito-games/boveda/blob/main/server/configs/launchd/games.cafecito.boveda-agent.plist
[launchd-readme]: https://github.com/cafecito-games/boveda/blob/main/server/configs/launchd/README.md
[compose]: https://github.com/cafecito-games/boveda/blob/main/docker-compose.yaml
[container]: https://github.com/cafecito-games/boveda/blob/main/server/configs/container.yaml

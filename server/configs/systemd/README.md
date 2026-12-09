# Hardened systemd Units

This directory ships two hardened unit files and optional Linuxbrew drop-in overrides:

- [`boveda.service`](boveda.service) — runs `boveda serve` under a dedicated `boveda` system user.
- [`boveda-agent@.service`](boveda-agent@.service) — template unit running `boveda agent` for `/etc/boveda/agent-%i.yaml` under `boveda-agent` with a tmpfs token sink under `/run/boveda`.
- [`boveda.service.d/linuxbrew.conf`](boveda.service.d/linuxbrew.conf) and [`boveda-agent@.service.d/linuxbrew.conf`](boveda-agent@.service.d/linuxbrew.conf) — drop-in overrides for Homebrew on Linux (`/home/linuxbrew/.linuxbrew`).

## `ProtectHome=yes` and binaries under `/home` (Linuxbrew)

Both base units keep `ProtectHome=yes` as the secure default, which makes `/home`, `/root`, and `/run/user` inaccessible inside the service's mount namespace.

If `boveda` is installed via Homebrew on Linux (`brew install cafecito-games/tap/boveda`), the binary lives at `/home/linuxbrew/.linuxbrew/bin/boveda` (a symlink into `/home/linuxbrew/.linuxbrew/Caskroom/...` or `Cellar/...`). With `ProtectHome=yes`:

- Pointing `ExecStart` directly at `/home/linuxbrew/.linuxbrew/bin/boveda` fails at startup with `203/EXEC` (`No such file or directory`).
- Symlinking `/usr/local/bin/boveda -> /home/linuxbrew/.linuxbrew/bin/boveda` also fails, because the symlink target under `/home` is still masked.

Choose one of two supported setups on Linuxbrew hosts:

### Option 1: Install the Linuxbrew drop-in (recommended for `brew upgrade` parity)

The shipped drop-in replaces `ProtectHome=yes` with `ProtectHome=tmpfs` + `BindReadOnlyPaths=/home/linuxbrew/.linuxbrew` and resets `ExecStart=`. All user home directories, `/root`, and `/run/user` remain hidden on empty read-only tmpfs mounts; only the Linuxbrew prefix is mounted read-only so both the symlink and its Caskroom/Cellar target stay valid across `brew upgrade boveda`.

For `boveda-agent@.service` (applies to every `boveda-agent@<profile>` instance):

```sh
sudo install -m 0644 server/configs/systemd/boveda-agent@.service /etc/systemd/system/boveda-agent@.service
sudo install -d -m 0755 /etc/systemd/system/boveda-agent@.service.d
sudo install -m 0644 server/configs/systemd/boveda-agent@.service.d/linuxbrew.conf \
  /etc/systemd/system/boveda-agent@.service.d/linuxbrew.conf
sudo systemctl daemon-reload
sudo systemctl enable --now boveda-agent@app
```

For `boveda.service`:

```sh
sudo install -m 0644 server/configs/systemd/boveda.service /etc/systemd/system/boveda.service
sudo install -d -m 0755 /etc/systemd/system/boveda.service.d
sudo install -m 0644 server/configs/systemd/boveda.service.d/linuxbrew.conf \
  /etc/systemd/system/boveda.service.d/linuxbrew.conf
sudo systemctl daemon-reload
sudo systemctl enable --now boveda
```

Notes:

- If `brew --prefix` is not `/home/linuxbrew/.linuxbrew`, edit both `BindReadOnlyPaths=` and `ExecStart=` in the installed `linuxbrew.conf` to match `$(brew --prefix)`.
- Make sure the service user (`boveda` or `boveda-agent`) has execute/traverse permission on the Homebrew prefix (standard Linuxbrew installs use `0755`).
- Trust boundary: any user who can write to the Homebrew prefix can replace the binary run on the next service restart. If you require a strictly root-owned binary, use Option 2.

### Option 2: Copy a root-owned binary outside `/home` (keeps `ProtectHome=yes`)

Keep the base unit unmodified with `ProtectHome=yes` and install a root-owned copy at `/usr/local/bin/boveda` (or install from the GitHub release archive directly into `/usr/local/bin/boveda`):

```sh
BOVEDA_REAL=$(readlink -f "$(command -v boveda)")
sudo install -m 0755 -o root -g root "$BOVEDA_REAL" /usr/local/bin/boveda
```

**Upgrade drift warning:** `brew upgrade boveda` updates `/home/linuxbrew/.linuxbrew/bin/boveda` without updating `/usr/local/bin/boveda`. After every `brew upgrade`, re-run the `install` command above and restart the service (`sudo systemctl restart boveda-agent@app` / `sudo systemctl restart boveda`). Check for drift by comparing versions:

```sh
boveda version
/usr/local/bin/boveda version
```

For non-Homebrew user-directory installs (such as `go install` under `/home/<user>/go/bin/boveda` or `/root/go/bin/boveda`), always use Option 2 rather than bind-mounting a personal home directory into a system service.

## Verify effective unit configuration

```sh
systemctl cat boveda-agent@app
systemctl status boveda-agent@app
journalctl -u boveda-agent@app -n 30 --no-pager
```

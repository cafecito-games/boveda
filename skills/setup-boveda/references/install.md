# Installing Boveda

## Pick a route

| Route | Works on | Needs | Use it when |
|---|---|---|---|
| **Docker image** | any Linux/macOS/Windows host with a container runtime | Docker | The host already runs containers, or nothing should touch the host toolchain. |
| **Homebrew** | macOS, Linux (Linuxbrew) | Homebrew | Mac workstations/servers, or Linux hosts already managing CLI tools with Linuxbrew (on Linux with `systemd`, requires the shipped Linuxbrew drop-in or a copy outside `/home` — see [service.md](service.md)). |
| **Release archive** | Linux, macOS, Windows · `amd64` / `arm64` | `curl`, `tar` | Any Linux VM without Docker. The standard choice for a `systemd` server + `boveda agent` host. |
| **`go install`** | anywhere with a Go toolchain | Go 1.26+ | Contributing, or testing an unreleased commit. Not for production. |

Detect the platform before choosing:

```sh
uname -sm            # Darwin arm64 | Linux x86_64 | Linux aarch64
command -v docker brew go
```

Map `uname -m` to the release arch: `x86_64` → `amd64`, `aarch64`/`arm64` → `arm64`.

## Docker image

Published per release to GHCR, multi-architecture (`linux/amd64`, `linux/arm64`):

```sh
docker pull ghcr.io/cafecito-games/boveda:latest
```

Tags: `vX.Y.Z` and `X.Y.Z` are immutable; `X.Y` and `latest` move only to the newest *stable*
release. **Pin `vX.Y.Z` on a production server** so an unattended pull cannot upgrade you mid-week.

The runtime is `gcr.io/distroless/static:nonroot`: no shell, no package manager, no `curl`. Plan
for three consequences:

- `docker exec <container> sh` fails because there is no shell. Debug from `docker logs` and the
  Admin API (`boveda admin status --json`, `boveda audit list --json`).
- A container-internal `HEALTHCHECK` cannot run `curl`. Probe `GET /v1/readyz` externally on the
  workload or admin listener; `/v1/healthz` and `/v1/readyz` are exempt from bearer auth.
- The process runs as uid **`65532`** (`nonroot`). Any bind-mounted `master.kek` or local
  `file_dir` keeps its host ownership — a `0400` root-owned keyfile fails to open inside the
  container. Either `chown 65532:65532` the bind-mounted file/directory, use a named Docker volume
  for `file_dir`, or supply the KEK via `BOVEDA_KEK` (env / Docker secret):

```sh
sudo chown 65532:65532 /etc/boveda/master.kek
sudo chmod 0400 /etc/boveda/master.kek
# If using driver: "file" with a bind mount instead of a named volume:
sudo chown -R 65532:65532 /var/lib/boveda
```

`ENTRYPOINT` is the `boveda` binary itself, so the same image doubles as the CLI:

```sh
docker run --rm --network container:boveda ghcr.io/cafecito-games/boveda:latest \
  admin status --url http://127.0.0.1:8444 --token "$BOVEDA_TOKEN" --json
```

Note the argument order: `docker run <image> admin status …`, not `docker run <image> boveda admin status …`.

## Homebrew

```sh
brew install cafecito-games/tap/boveda
```

Works on macOS and Linux (Linuxbrew):

- **On macOS**, the cask postflight automatically removes `com.apple.quarantine` so the binary runs
  without a Gatekeeper prompt.
- **On Linux (Linuxbrew)**, Homebrew installs `/home/linuxbrew/.linuxbrew/bin/boveda` (a symlink
  into `/home/linuxbrew/.linuxbrew/Caskroom/...`). Because the shipped `systemd` units set
  `ProtectHome=yes`, you must either apply the shipped Linuxbrew drop-in (`ProtectHome=tmpfs` +
  `BindReadOnlyPaths=/home/linuxbrew/.linuxbrew`) or copy the binary outside `/home` — see
  [service.md](service.md). For a plain Linux server without Linuxbrew, prefer the release archive
  at `/usr/local/bin/boveda`.

`brew upgrade` handles updates; `brew services` is *not* wired up, so see [service.md](service.md)
for `systemd`/`launchd`.

## Release archive

Prebuilt static binaries are attached to every
[release](https://github.com/cafecito-games/boveda/releases) and named
`boveda_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows), where `<os>` is `darwin`, `linux`, or
`windows`, `<arch>` is `amd64` or `arm64`, and `<version>` has **no `v` prefix**. `checksums.txt`
covers every archive.

Resolve the latest stable version instead of guessing:

```sh
VERSION=$(curl -fsSL https://api.github.com/repos/cafecito-games/boveda/releases/latest \
  | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
OS=linux               # darwin | linux
ARCH=amd64             # amd64 | arm64
BASE="https://github.com/cafecito-games/boveda/releases/download/v${VERSION}"

curl -fsSLO "${BASE}/boveda_${VERSION}_${OS}_${ARCH}.tar.gz"
curl -fsSLO "${BASE}/checksums.txt"
sha256sum --ignore-missing -c checksums.txt     # macOS: shasum -a 256 --ignore-missing -c checksums.txt
tar -xzf "boveda_${VERSION}_${OS}_${ARCH}.tar.gz" boveda
sudo install -m 0755 boveda /usr/local/bin/boveda
```

Always verify `checksums.txt` before installing a secret-manager binary.

**On macOS**, a tarball download is quarantined by Gatekeeper until cleared (Homebrew handles this
for you; `curl` does not):

```sh
xattr -dr com.apple.quarantine /usr/local/bin/boveda
```

## `go install`

```sh
go install github.com/cafecito-games/boveda/server/cmd/boveda@latest
```

Requires Go 1.26 or later and installs into `$(go env GOPATH)/bin`, which may not be on `PATH`
and typically lives under `/home/<user>/go/bin` (masked by `ProtectHome=yes` under `systemd` unless
copied to `/usr/local/bin/boveda` — see [service.md](service.md)).
This route does **not** stamp release ldflags, so `boveda version --json` reports `version: "dev"`,
`commit: "none"`, `date: "unknown"` — expected, not a broken build. Prefer a tagged release or
pinned container image for anything long-lived.

## Confirm the install

```sh
boveda version --json      # or: docker run --rm ghcr.io/cafecito-games/boveda:latest version --json
boveda describe --json     # authoritative machine-readable map of every command and flag
```

Read `boveda describe --json` rather than guessing a flag name.

Exit codes across the whole CLI: `0` success, `1` runtime or API failure, `2` usage or flag error,
`3` auth or permission denied, `4` not found. JSON goes strictly to stdout; logs and errors go to
stderr.

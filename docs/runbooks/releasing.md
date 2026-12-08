# Releasing Boveda

Boveda is a polyglot monorepo with independent Go modules for the Go SDK
(`sdk/go`) and the server/CLI (`server`). Because `server` imports
`github.com/cafecito-games/boveda/sdk/go` without a `replace` directive (so
`go install github.com/cafecito-games/boveda/server/cmd/boveda@latest` works
out of the box), releases follow a strict two-step order whenever `sdk/go` has
changes that `server` depends on.

## Tag Formats

| Artifact | Tag format | Notes |
| --- | --- | --- |
| Go SDK (`sdk/go`) | `sdk/go/vX.Y.Z` | Nested Go module tag for `github.com/cafecito-games/boveda/sdk/go`. |
| Server & CLI (`server`) | `server/vA.B.C` | Nested Go module tag for `github.com/cafecito-games/boveda/server`. |
| GitHub Action (`action`) | `action/vX.Y.Z` (+ floating `action/vX`) | Releases `cafecito-games/boveda/action` independently of Go modules and iOS. |
| iOS app (`ios`) | `ios-X.Y.Z` | Deliberately omits a leading `v` so the Go toolchain never treats `ios/` as a Go module. |

## Two-Step Release Order

### Automated (Recommended)

Run the **Release** GitHub Actions workflow (`workflow_dispatch`) from `main`:

- **`component: both`** (use whenever `sdk/go` changed alongside `server`):
  1. Verifies `sdk/go` independently (`GOWORK=off go test -race ./...`).
  2. Computes, tags, and pushes `sdk/go/vX.Y.Z`.
  3. Warms `proxy.golang.org` for `github.com/cafecito-games/boveda/sdk/go@vX.Y.Z`.
  4. Bumps `server/go.mod` to require `github.com/cafecito-games/boveda/sdk/go vX.Y.Z`, runs `GOWORK=off go mod tidy`, and pushes the bump commit to `main`.
  5. Runs `task server:check:release-order` (`GOWORK=off`), tags `server/vA.B.C`, and runs GoReleaser (`server/.goreleaser.yaml`) to publish binaries, GHCR container images, and the Homebrew cask.
- **`component: sdk/go`**: tags and publishes `sdk/go/vX.Y.Z` only.
- **`component: server`**: verifies `GOWORK=off`, tags `server/vA.B.C`, and runs GoReleaser.

### Manual

If tagging manually from a clean `main` checkout:

```bash
# 1. Tag and push the Go SDK first
git tag --annotate sdk/go/v0.1.0 --message "boveda sdk/go v0.1.0"
git push origin refs/tags/sdk/go/v0.1.0

# 2. Wait for proxy.golang.org to index the new SDK version, then bump server/go.mod
cd server
GOWORK=off go get github.com/cafecito-games/boveda/sdk/go@v0.1.0
GOWORK=off go mod tidy
cd ..
git add server/go.mod server/go.sum
git commit -m "chore(server): bump sdk/go to v0.1.0"
git push origin main

# 3. Verify the GOWORK=off gate locally, then tag and push the server release
task check:release-order
git tag --annotate server/v0.1.0 --message "boveda server v0.1.0"
git push origin refs/tags/server/v0.1.0
```

> **GoReleaser OSS note:** `server/.goreleaser.yaml` runs on GoReleaser OSS,
> which expects a plain SemVer tag in `GORELEASER_CURRENT_TAG`. The `release.yml`
> workflow strips the `server/` prefix (`server/v0.1.0` -> `v0.1.0`) and passes
> `GORELEASER_CURRENT_TAG=v0.1.0` with `--skip=validate`, while `git.ignore_tags`
> ignores `sdk/*` and `ios-*` tags.

## How the `GOWORK=off` Gate Works

Local development uses the root `go.work` file (`use ./sdk/go ./server`) so
changes to `sdk/go` and `server` can be developed and tested together in a
single commit.

However, `go install github.com/cafecito-games/boveda/server/cmd/boveda@latest`
ignores `go.work` and refuses any `replace` directive in `server/go.mod`. To
catch release-ordering drift at PR time instead of tag time, `task ci` and
`pr-checks.yml` run `task check:release-order`, which:

1. Rejects any `replace` directive in `server/go.mod` (`task server:check:no-replace`).
2. Runs `GOWORK=off go build ./...` and `GOWORK=off go test -count=1 ./...` inside `server/`.

If `task check:release-order` fails on your PR, `server/` is referencing an
unreleased symbol or behavior in `sdk/go`. Tag and release `sdk/go` first, bump
`server/go.mod` to the newly published version, and re-run `task ci`.

## Verifying a Release from a Clean Module Cache

After both tags are published, confirm external consumers can install both
modules cleanly:

```bash
# Verify Go SDK download
TMPDIR=$(mktemp -d)
(cd "$TMPDIR" && go mod init example.com/check && GOWORK=off go get github.com/cafecito-games/boveda/sdk/go@v0.1.0)
rm -rf "$TMPDIR"

# Verify CLI installation
GOWORK=off GOBIN=$(mktemp -d) go install github.com/cafecito-games/boveda/server/cmd/boveda@latest
```

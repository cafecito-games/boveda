# Releasing Boveda

Boveda is a polyglot monorepo with independent Go modules for the Go SDK
(`sdk/go`) and the server/CLI (`server`). Because `server` imports
`github.com/cafecito-games/boveda/sdk/go` without a `replace` directive (so
`go install github.com/cafecito-games/boveda/server/cmd/boveda@latest` works
out of the box), releases follow a strict order whenever `sdk/go` has
changes that `server` depends on.

## Tag Formats

| Artifact | Tag format | Notes |
| --- | --- | --- |
| Go SDK (`sdk/go`) | `sdk/go/vX.Y.Z` | Nested Go module tag for `github.com/cafecito-games/boveda/sdk/go`. |
| Server & CLI (`server`) | `server/vA.B.C` | Nested Go module tag for `github.com/cafecito-games/boveda/server`. |
| GitHub Action (`action`) | `action/vX.Y.Z` (+ floating `action/vX`) | Releases `cafecito-games/boveda/action` independently of Go modules and iOS. |
| iOS app (`ios`) | `ios-X.Y.Z` | Deliberately omits a leading `v` so the Go toolchain never treats `ios/` as a Go module. |

## SDK and Server Release Order

### Combined release

Run **Release** from `main` with `component: both` and the desired increment.
The workflow publishes the SDK, opens the server dependency PR, and enables
auto-merge. Once the required checks pass and the PR merges, GoReleaser
publishes the server from the PR's merge commit.

Install a GitHub App on this repository with **Contents** and **Pull requests**
read/write permissions. Set the repository Actions variable
`RELEASE_APP_CLIENT_ID` to the App's client ID and the Actions secret
`RELEASE_APP_PRIVATE_KEY` to its private key. Enable repository auto-merge and
allow squash merges. The workflow keeps the required checks on `main` in place.

The workflow waits up to 30 minutes for the dependency PR. Check the PR linked
in the run summary if checks fail or the wait times out. Once the PR can merge,
rerun the failed jobs of the same run to reuse its dependency PR and any tags
it already pushed.

### Separate releases

1. Run **Release** from `main` with `component: sdk/go` and the desired increment.
   This verifies and tags the SDK, then waits for the Go module proxy. If the
   desired SDK tag already exists, use that version and skip this dispatch.
2. Update the server's SDK dependency on a branch and merge the change through
   a pull request. Replace `vX.Y.Z` with the published SDK version.

   ```bash
   git switch -c chore/bump-go-sdk
   (
     cd server
     GOWORK=off go get github.com/cafecito-games/boveda/sdk/go@vX.Y.Z
     GOWORK=off go mod tidy
   )
   task check:release-order
   git add server/go.mod server/go.sum
   git commit -m "chore(server): bump sdk/go to vX.Y.Z"
   git push -u origin chore/bump-go-sdk
   gh pr create
   ```
3. After the pull request merges, run **Release** from `main` with
   `component: server` and the desired increment. The workflow runs the
   standalone Go module checks, tags the server, and publishes via GoReleaser.

For a server-only release with no SDK dependency update, run step 3 directly.
You can also trigger either release by pushing the corresponding component tag
from the intended commit on `main`.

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

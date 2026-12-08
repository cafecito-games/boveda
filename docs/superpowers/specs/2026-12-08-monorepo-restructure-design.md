# Monorepo Restructure

Date: 2026-12-08
Status: Approved design, not yet implemented
Sub-project: 1 of 3 — gates both the Huma migration and the iOS client

## Purpose

Turn a Go-only repository into a polyglot monorepo that can hold the server, a
Go SDK, a Swift SDK, an iOS client, and later Android and web clients, with each
boundary enforced rather than assumed.

## Why now

The module has **no git tags**. It has never been released, so no import path is
depended on by anything outside this repository and no version is cached in
`proxy.golang.org`. Restructuring today costs a mechanical move and a README
edit. Every release makes it more expensive, and after the first external
consumer it becomes a breaking change that needs a `/v2` path.

## Target layout

```
go.work                       # use ./server ./sdk/go
api/                          # language-neutral contract
  workload.openapi.yaml
  admin.openapi.yaml
  testdata/fixtures/*.json
server/
  go.mod                      # github.com/cafecito-games/boveda/server
  .goreleaser.yaml
  cmd/boveda/
  internal/…
sdk/
  go/
    go.mod                    # github.com/cafecito-games/boveda/sdk/go   (was pkg/client)
  swift/
    Package.swift             # BovedaKit: generated clients, core types, credentials
ios/
  Boveda.xcodeproj
  fastlane/
android/                      # README only
web/                          # README only
skills/ demo/ docs/ configs/
```

`sdk/swift/` rather than nesting the Swift packages under `ios/`: a future
macOS, visionOS or CLI-adjacent Swift consumer should share the SDK without
reaching into the iOS app's directory.

No stub `ios/go.mod` is needed. With `server/` and `sdk/go/` as the only Go
modules, the `ios/` tree sits outside every module, so no module zip can
include it. This is a genuine advantage of separate modules over a single root
module, where `ios/` would have needed the stub to stay out of the zip.

## Module strategy

### Precedent and where Boveda differs

`../observe` uses this shape: a nested `sdk/go/go.mod` with prefixed tags
(`sdk/go/v0.3.0` alongside `v0.3.0`), no `go.work`, no `replace`. That works
there because **the observe server never imports its own SDK** — the SDK exists
only for external consumers.

Boveda is not in that position. `pkg/client` is imported across 19 files in
`cmd/boveda`, `internal/broker`, `internal/tui` and tests. After the move,
`server` depends on `sdk/go` as a cross-module dependency, which observe never
has to solve.

### The `go install` constraint

`go install module/cmd@version` ignores `go.work` entirely, and refuses a main
module containing `replace` directives. So `server/go.mod` must carry a real
`require github.com/cafecito-games/boveda/sdk/go vX.Y.Z` at a published tag.
A `replace` pointing at `../sdk/go` would break
`go install github.com/cafecito-games/boveda/server/cmd/boveda@latest`.

### Resolution

Three pieces, together:

1. **Committed `go.work`** at the repository root, with `use ./server ./sdk/go`.
   Local development, `task test` and ordinary CI resolve `sdk/go` to the
   working tree, so the server and SDK can be changed in one commit.
2. **A `GOWORK=off` gate in CI.** `task ci` additionally runs
   `GOWORK=off go build ./...` and `GOWORK=off go test ./...` inside `server/`.
   This fails exactly when `server` needs SDK changes that have not been tagged
   yet, which is the release-ordering alarm. Without it, a release would fail
   at tag time with a confusing resolution error instead of at PR time with a
   clear one.
3. **Ordered releases.** Tag `sdk/go/vX.Y.Z`, bump `server/go.mod` to it, then
   tag `server/vA.B.C`. The release workflow performs both steps so the order
   cannot be got wrong by hand.

This is the cost of separate modules, stated plainly: during the Huma migration
the generated API surface and the server move together, so SDK releases will be
frequent and most server releases will be preceded by one.

### Compiler-enforced boundary

`server/internal/…` is importable only from within `server/…`. After the move,
`sdk/go` *cannot* import server internals even by accident — the boundary stops
being a convention and becomes a build error.

`pkg/client` already imports nothing from `internal/`, verified before this
design was written, so the move needs no untangling.

## `api/` sits outside every module

The OpenAPI documents and the shared test fixtures are consumed by Go, Swift and
any future client, so they belong to none of them.

Being outside a module costs nothing here, because the Huma design serves no
description at runtime and therefore nothing needs `go:embed` to reach them. Had
we chosen to embed and serve the documents, they would have had to live inside
`server/`, and the Swift build would have had to reach into the server's tree.

## Tags and versions

| Artifact | Tag form | Released by |
| --- | --- | --- |
| Go SDK | `sdk/go/v0.1.0` | `release-sdk-go` job |
| Server and CLI | `server/v0.1.0` | goreleaser, `monorepo.tag_prefix: server/` |
| iOS app | `ios-0.1.0` | Fastlane `beta` lane |

iOS tags deliberately omit the leading `v`: a tag of the form `ios/v1.0.0` would
be read by the Go toolchain as a version of a nested module at `ios/`.

`go install` path becomes:

```
go install github.com/cafecito-games/boveda/server/cmd/boveda@latest
```

README, SPEC.md, the skills package and the Dockerfiles are updated to match.
This longer path is the main user-visible cost of moving the server out of the
repository root.

## Task and CI reorganization

`Taskfile.yml` becomes a root orchestrator delegating to per-component
namespaces: `server:*`, `sdk:go:*`, `ios:*`. `task ci` runs the Go checks across
the workspace, plus the `GOWORK=off` gate. The iOS tasks are skipped on
non-Darwin hosts.

| Workflow | Trigger | Runner |
| --- | --- | --- |
| `pr-checks.yml` | `server/**`, `sdk/go/**`, `api/**`, `go.work` | Linux |
| `release.yml` | `server/v*`, `sdk/go/v*` | Linux |
| `ios.yml` | `ios/**`, `sdk/swift/**`, `api/*.openapi.yaml` | macOS |
| `ios-signing-canary.yml` | monthly schedule | macOS |

### The signing canary, and why it exists

Path-filtering `ios.yml` saves macOS runner minutes, which are billed at roughly
ten times the Linux rate. It also creates a specific trap: Apple distribution
certificates and provisioning profiles expire annually, and an expired one
breaks the build with no code change. Because the workflow only runs when
`ios/**` changes, the breakage stays invisible until the next time someone
touches the app — possibly months later, in a repository where most work is
server-side Go, where it will look like the app broke.

`ios-signing-canary.yml` runs monthly: `fastlane match --readonly` plus a
build-only lane, and opens a GitHub issue on failure. Expiry then arrives as a
dated warning rather than as a mystery.

`docs/runbooks/ios-signing.md` records who owns the Apple Developer account,
where the `match` passphrase and the App Store Connect API key are stored, the
lifetime of each credential, and the renewal steps.

## Migration mechanics

Every move uses `git mv` so history follows the files. Import paths are rewritten
mechanically. No behaviour changes, no refactoring in the same commit: `task ci`
is green before and green after, with the same tests.

This lands as its own pull request, ahead of the Huma work. Combining a
whole-repository move with a 38-handler framework migration would produce a diff
nobody can review.

## Risks

| Risk | Mitigation |
| --- | --- |
| `go install` breaks via a `replace` creeping into `server/go.mod` | `GOWORK=off` CI gate; a lint check rejecting `replace` in `server/go.mod` |
| Server released against an unreleased SDK change | `GOWORK=off` gate catches it at PR time; release workflow enforces order |
| Contributors confused by the two-step release | `docs/runbooks/releasing.md`, and the workflow does both steps |
| Longer `go install` path breaks existing instructions | No external consumers exist; README, SPEC.md, skills and Dockerfiles updated in the same PR |
| Expired Apple credentials surface months later as a mystery | Monthly signing canary plus the signing runbook |
| Import-path rewrite misses a reference | `task ci` plus `GOWORK=off` build; both fail on any unresolved import |

## Sequence

1. Create `go.work`, `api/`, `android/README.md`, `web/README.md`.
2. `git mv pkg/client sdk/go`, add `sdk/go/go.mod`, rewrite import paths.
3. `git mv cmd internal configs server/`, add `server/go.mod` requiring
   `sdk/go`, rewrite import paths.
4. Move `.goreleaser.yaml` to `server/` and add `monorepo.tag_prefix: server/`.
   Update Dockerfiles.
5. Reorganize `Taskfile.yml` into namespaces; add the `GOWORK=off` gate.
6. Update `pr-checks.yml` and `release.yml` with path filters and the two-step
   release order.
7. Update README, SPEC.md, AGENTS.md and the skills package for the new paths.
8. Tag `sdk/go/v0.1.0` and `server/v0.1.0` to prove the release path end to end
   before any further work depends on it.

Steps 1 to 7 are one pull request. Step 8 is the proof.

## Acceptance criteria

- [ ] `go.work` exists and lists `./server` and `./sdk/go`.
- [ ] `server/go.mod` requires `sdk/go` at a published version, with no
      `replace`.
- [ ] `go install github.com/cafecito-games/boveda/server/cmd/boveda@latest`
      succeeds from a clean module cache after step 8.
- [ ] `go get github.com/cafecito-games/boveda/sdk/go` succeeds.
- [ ] `sdk/go` imports nothing from `server/internal`, enforced by the compiler.
- [ ] `task ci` passes, including `GOWORK=off` build and test inside `server/`.
- [ ] The `GOWORK=off` gate demonstrably fails when `server` uses an untagged
      SDK change, verified once deliberately.
- [ ] `git log --follow` traces history through the move for a moved file.
- [ ] No test content changed in the restructure commit.
- [ ] README, SPEC.md, AGENTS.md, Dockerfiles and skills reference the new paths.
- [ ] `android/` and `web/` contain a README and nothing else.

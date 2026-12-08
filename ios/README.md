<!--
Copyright (c) 2026 Cafecito Games LLC
SPDX-License-Identifier: MIT
-->

# Boveda for iOS

Native iOS and iPadOS client for Boveda, built on the shared Swift SDK (`sdk/swift/`) and modular local SwiftPM packages (`ios/Packages/`), wrapped in a thin XcodeGen-managed app shell (`ios/Boveda.xcodeproj`). See [`docs/superpowers/specs/2026-12-08-ios-client-design.md`](../docs/superpowers/specs/2026-12-08-ios-client-design.md) for the architecture and product design.

## Repository Layout

- `../sdk/swift/` — Shared Swift 6.2 SDK (`BovedaCore`, `BovedaAPI`, `BovedaCredentials`, `BovedaCache`, `BovedaTestSupport`, plus build-time generated `WorkloadClient` and `AdminClient` symlinked to `api/*.openapi.yaml`).
- `Packages/BovedaDesign/` — Design tokens (`BovedaColors`, `BovedaTypography`, `BovedaSpacing`) and shared SwiftUI components (`defaultIsolation(MainActor.self)`).
- `Packages/BovedaFeatures/` — Feature modules (`Browse`, `Admin`, `Activity`, `Settings`, `Enrollment`), depending only on `BovedaCore` and `BovedaDesign`.
- `App/` — Thin iOS/iPadOS composition root (`Boveda`) and asset catalog (`App/Resources/Assets.xcassets/`).
- `project.yml` — XcodeGen manifest generating `ios/Boveda.xcodeproj` deterministically (`task ios:project`).
- `fastlane/` — Fastlane configuration (`Appfile`, `Matchfile`, `Fastfile`, `release_helpers.rb`, `release_helpers_test.rb`, `.fastlane-version`).
- `scripts/` — Simulator destination resolver (`simulator-destination.sh`) and Infisical credential wrapper (`with-ios-secrets.sh`).

## Commands

Run from the repository root on macOS (Xcode 26+ / Swift 6.2+, Task, SwiftLint, XcodeGen):

- `task ios:project` — regenerates `ios/Boveda.xcodeproj` from `ios/project.yml`.
- `task ios:sdk:test` — runs `swift test` for `sdk/swift`.
- `task ios:build` — builds `sdk/swift`, `BovedaDesign`, `BovedaFeatures`, and `Boveda.xcodeproj` for `generic/platform=iOS Simulator` using a shared `ios/.build/DerivedData`.
- `task ios:test` — runs Swift Testing suites across `sdk/swift`, `BovedaDesign`, `BovedaFeatures`, and `Boveda.xcodeproj` on an available iOS 26.0+ Simulator (override with `IOS_DESTINATION='platform=iOS Simulator,id=...'` or `IOS_DEVICE_FAMILY=ipad`).
- `task ios:lint` — runs `swiftlint lint --strict --config .swiftlint.yml` across `sdk/swift/` and `ios/`.
- `task ios:fastlane:test` — syntax-checks Fastlane Ruby files and runs helper unit tests (no Apple credentials needed; runs on Linux and macOS).
- `task ios:fastlane:dry-run` — runs `fastlane ios dry_run` to validate the iOS SDK floor, AppIcon asset, Ruby syntax, and helper tests without Apple credentials.
- `task ios:match:setup` — provisions or updates the App Store certificate and provisioning profile for `games.cafecito.platform.boveda` in `cafecito-games/ios-certificates` (`readonly:false`) via Infisical.
- `task ios:match:readonly` — syncs the App Store certificate and provisioning profile read-only via Infisical.
- `task ios:match:refresh` — force-regenerates the App Store provisioning profile (`readonly:false force:true`) after an App ID capability change.
- `task ios:testflight` — builds a signed Release `.ipa` and uploads **Boveda** (`games.cafecito.platform.boveda`) to **internal TestFlight** via Infisical.

All `xcodebuild` commands and Fastlane archive/IPA outputs write to `ios/.build/` (`ios/.build/DerivedData` and `ios/.build/fastlane`, both gitignored) instead of `~/Library/Developer/Xcode/DerivedData`, keeping worktrees self-contained.

## TestFlight Publishing (Internal Only)

**Boveda** (`games.cafecito.platform.boveda`) is distributed to **internal TestFlight testers only**. `ios/fastlane/Fastfile` enforces `distribute_external: false`, `notify_external_testers: false`, and `skip_waiting_for_build_processing: true`, and never attaches external beta groups.

See [`docs/runbooks/ios-signing.md`](../docs/runbooks/ios-signing.md) for credential ownership, App Store Connect setup, Infisical `/client/ios` secret mapping, monthly signing canary triage, and certificate renewal procedures.

### Quick Publishing Commands (Mac)

First-time provisioning of the App Store profile for `games.cafecito.platform.boveda` (requires write SSH access to `cafecito-games/ios-certificates`):

```sh
task ios:match:setup
```

Build and upload to internal TestFlight (auto-increments `CURRENT_PROJECT_VERSION` from `latest_testflight_build_number + 1`, falling back to `1` on the first upload):

```sh
task ios:testflight
```

Override marketing version or build number when needed:

```sh
VERSION=1.0.0 task ios:testflight
VERSION=1.0.0 BUILD_NUMBER=42 task ios:testflight
```

Bump `MARKETING_VERSION` in `ios/project.yml` and regenerate `ios/Boveda.xcodeproj`:

```sh
(cd ios && fastlane ios bump part:patch)
(cd ios && fastlane ios bump version:1.1.0)
```

### GitHub Actions Workflows

- `.github/workflows/ios.yml` — Path-filtered PR and `main` checks on `macos-26` (Fastlane tests, SwiftLint, SwiftPM + XcodeGen simulator builds and Swift Testing suites).
- `.github/workflows/ios-testflight.yml` — Triggered by `ios-*` tags (e.g. `ios-1.0.0`, automatically stripping `ios-`), `workflow_dispatch`, or `workflow_call` from `release.yml`. Builds a signed Release `.ipa`, uploads to internal TestFlight, and retains `*.dSYM.zip` for 90 days.
- `.github/workflows/ios-signing-canary.yml` — Monthly schedule (`0 9 1 * *`) and `workflow_dispatch` verifying `match_appstore readonly:true` and signed Release `build readonly:true`; opens or comments on an `iOS signing canary failed` issue on failure.
- `.github/workflows/release.yml` — Calls `ios-testflight.yml` after `release-server` only when repository variable `IOS_TESTFLIGHT_ENABLED` is `true`, or when dispatched with `component: ios`.

## Versioning and Go Isolation

- Release tags for iOS use `ios-X.Y.Z` without a leading `v` so the Go toolchain never interprets `ios/` as a nested Go module.
- `ios/` and `sdk/swift/` sit outside `go.work` and every `go.mod`. `task ci` remains Go-only and runs on Linux without requiring a Mac.
- Every Swift source file carries the Cafecito Games LLC MIT SPDX header (`// Copyright (c) 2026 Cafecito Games LLC` / `// SPDX-License-Identifier: MIT`), enforced by `ios/.swiftlint.yml` (`file_header` rule).

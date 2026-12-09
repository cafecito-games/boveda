<!--
Copyright (c) 2026 Cafecito Games LLC
SPDX-License-Identifier: MIT
-->

# iOS Signing & TestFlight Runbook

This runbook documents code signing, credential ownership, App Store Connect setup, TestFlight publishing, monthly canary triage, and certificate renewal for the **Boveda** iOS and iPadOS client (`games.cafecito.platform.boveda`).

## Overview

| Item | Value |
| --- | --- |
| Bundle Identifier | `games.cafecito.platform.boveda` |
| App Name | Boveda |
| Xcode Project | `ios/Boveda.xcodeproj` (generated from `ios/project.yml` via XcodeGen) |
| Scheme / App Target | `Boveda` |
| Match Repository | `git@github.com:cafecito-games/ios-certificates.git` (overridable via `MATCH_GIT_URL`) |
| Distribution Channel | Internal TestFlight only (`distribute_external: false`, `notify_external_testers: false`) |
| Minimum iPhoneOS SDK Floor | `26.0` (`BovedaFastlane::MIN_IOS_SDK_VERSION` in `ios/fastlane/release_helpers.rb`) |
| Release Tag Format | `ios-X.Y.Z` (no leading `v`, so Go tooling never treats `ios/` as a Go module) |

Local Debug and iOS Simulator builds (`task ios:build`, `task ios:test`, `task ios:sdk:test`, `task ios:fastlane:dry-run`) are unsigned and require zero Apple credentials.

## Credential Ownership & Inventory

| Credential | Owner | Storage | Lifetime / Rotation | Notes |
| --- | --- | --- | --- | --- |
| Apple Distribution Certificate | Cafecito Games Apple Developer Team Admin | Encrypted in `cafecito-games/ios-certificates` | 1 year | Shared across Cafecito Games iOS apps in `ios-certificates`. |
| Apple Development Certificate | Cafecito Games Apple Developer Team Admin | Encrypted in `cafecito-games/ios-certificates` | 1 year | Used for local device runs via `fastlane ios setup_signing`. |
| App Store Provisioning Profile (`match AppStore games.cafecito.platform.boveda`) | Cafecito Games Apple Developer Team Admin | Encrypted in `cafecito-games/ios-certificates` | 1 year (or invalidated on App ID capability change) | Re-generated with `task ios:match:refresh`. |
| Development Provisioning Profile (`match Development games.cafecito.platform.boveda`) | Cafecito Games Apple Developer Team Admin | Encrypted in `cafecito-games/ios-certificates` | 1 year (or invalidated on device list/capability change) | Synced via `fastlane ios setup_signing`. |
| `MATCH_PASSWORD` | Cafecito Games Platform Engineering | Infisical `prod` `/client/ios` (`match_password`) + optional GitHub secret fallback | Rotate on personnel change or compromise | Decrypts `cafecito-games/ios-certificates`. |
| `MATCH_SSH_PRIVATE_KEY` | Cafecito Games Platform Engineering | Infisical `prod` `/client/ios` (`match_ssh_private_key_base64`) + optional GitHub secret fallback | Rotate annually | **Read-only** GitHub deploy key on `cafecito-games/ios-certificates` used by CI. |
| App Store Connect API Key (`.p8`, Key ID, Issuer ID) | Cafecito Games Apple Developer Team Admin | Infisical `prod` `/client/ios` (`appstore_connect_key_id`, `appstore_connect_issuer_id`, `appstore_connect_private_key_base64`) + optional GitHub secret fallback | No automatic expiry; rotate annually or on compromise | Team API Key with **App Manager** (or **Admin**) role for `match` and `pilot`. |
| `APPLE_TEAM_ID` (optional) | Cafecito Games Apple Developer Team Admin | Infisical `prod` `/client/ios` (`apple_team_id`) or derived from `match` | Permanent | Resolved automatically from `sigh_games.cafecito.platform.boveda_appstore_team-id` when omitted. |

## First-Time App Store Connect App Creation Checklist

Complete these steps once before enabling automated TestFlight uploads for Boveda:

1. **Register the App ID in Apple Developer Portal**
   - Go to **Certificates, Identifiers & Profiles -> Identifiers -> + -> App IDs -> App**.
   - Description: `Boveda`
   - Bundle ID (Explicit): `games.cafecito.platform.boveda`
   - Capabilities: default capabilities only (Face ID and Camera are declared via `NSFaceIDUsageDescription` and `NSCameraUsageDescription` in `Info.plist`; no iCloud, Push Notifications, or App Groups entitlements are needed).
2. **Create the App Store Connect App Record**
   - Go to **App Store Connect -> Apps -> + -> New App**.
   - Platform: **iOS** (covers iPhone and iPad).
   - Name: `Boveda` (or `Boveda Vault` if `Boveda` is taken on the App Store).
   - Primary Language: `English (U.S.)`.
   - Bundle ID: select `games.cafecito.platform.boveda`.
   - SKU: `games.cafecito.platform.boveda`.
   - User Access: **Full Access** (or limit to internal team members).
3. **Verify Internal TestFlight Group & Export Compliance**
   - Under **TestFlight -> Internal Testing**, ensure an internal group (for example, `Cafecito Internal`) has auto-distribution enabled for internal builds.
   - Verify `ITSAppUsesNonExemptEncryption` is set appropriately in `ios/App/Info.plist` so TestFlight builds clear export compliance without manual portal intervention.
4. **Provision the Profile in `cafecito-games/ios-certificates`**
   - From a maintainer Mac with **write** SSH access to `git@github.com:cafecito-games/ios-certificates.git`:
     ```sh
     task ios:match:setup
     ```
   - Verify the new `profiles/appstore/AppStore_games.cafecito.platform.boveda.mobileprovision` commit landed in `cafecito-games/ios-certificates`.
5. **Create the `ios-release` Environment and Load Its Secrets**
   - Go to **Settings -> Environments -> New environment** and name it `ios-release`.
   - Add the secrets from the table in [Infisical `/client/ios` & GitHub Actions Secrets](#infisical-clientios--github-actions-secrets): `APPSTORE_CONNECT_KEY_ID`, `APPSTORE_CONNECT_ISSUER_ID`, `APPSTORE_CONNECT_PRIVATE_KEY_BASE64`, `MATCH_PASSWORD`, and `MATCH_SSH_PRIVATE_KEY` (plus optional `APPLE_TEAM_ID` and `MATCH_KEYCHAIN_PASSWORD`).
   - `MATCH_PASSWORD` and `MATCH_SSH_PRIVATE_KEY` have no organization-secret equivalent; copy them from Infisical `prod` `/client/ios` (`match_password`, `match_ssh_private_key_base64`).
   - Consider adding required reviewers to the environment so a public-repository `workflow_dispatch` cannot reach Apple credentials unattended.
6. **Run the First TestFlight Upload & Verify**
   - Run locally:
     ```sh
     task ios:testflight
     ```
   - Or trigger **Actions -> iOS TestFlight -> Run workflow**.
   - Install the build via the TestFlight app on both an iPhone and an iPad and confirm launch, enrollment, and Face ID gating.
   - The `beta` lane resolves an empty build number from `latest_testflight_build_number`, which requires the App Store Connect app record from step 2 to already exist. Pass an explicit `build_number` of `1` on the very first dispatch if that record is not in place yet.
7. **Enable Scheduled Canary and Optional Release Integration**
   - Run **Actions -> iOS Signing Canary -> Run workflow** (`workflow_dispatch`) and confirm it passes.
   - Optionally set repository variable `IOS_TESTFLIGHT_ENABLED=true` if you want `release.yml` server releases to automatically publish a matching TestFlight build.

## App Store Connect API Key Setup

1. In **App Store Connect -> Users and Access -> Integrations -> App Store Connect API -> Team Keys**, create (or reuse Cafecito's shared CI key) with the **App Manager** or **Admin** role.
2. Note the **Issuer ID** and **Key ID**, and download the `AuthKey_<KEY_ID>.p8` file (Apple only allows downloading it once).
3. Base64-encode the `.p8` key without line breaks:
   ```sh
   base64 -i AuthKey_<KEY_ID>.p8 | tr -d '\n'
   ```
4. Store the values in Infisical (`env=prod`, `path=/client/ios`) as `appstore_connect_key_id`, `appstore_connect_issuer_id`, and `appstore_connect_private_key_base64`, then securely delete the local `.p8` file.

## Infisical `/client/ios` & GitHub Actions Secrets

Both `.github/workflows/ios-testflight.yml` and `.github/workflows/ios-signing-canary.yml` load credentials using the same priority order:

1. **Infisical (recommended)** when repository variable `vars.INFISICAL_PROJECT_ID` is set:
   - **OIDC (preferred):** set `vars.INFISICAL_PROJECT_ID` and `vars.INFISICAL_IDENTITY_ID` (optional `vars.INFISICAL_HOST`, `vars.INFISICAL_ENV` default `prod`, `vars.INFISICAL_PATH` default `/client/ios`). Workflows request a GitHub OIDC JWT (`id-token: write`) with audience `https://github.com/cafecito-games`.
   - **Universal Auth fallback:** set `vars.INFISICAL_PROJECT_ID` plus `secrets.INFISICAL_CLIENT_ID` and `secrets.INFISICAL_CLIENT_SECRET`.
2. **Direct GitHub Actions secrets** (used when `vars.INFISICAL_PROJECT_ID` is unset, or as per-key overrides). GitHub secret names follow the Cafecito organization convention (`APPSTORE_CONNECT_*`); the Fastlane environment variables the workflow derives from them keep Fastlane's own names, so the two columns deliberately differ:

| Infisical Key (`/client/ios`) | GitHub Secret (`ios-release` environment) | Fastlane Env Var | Required |
| --- | --- | --- | --- |
| `appstore_connect_key_id` | `APPSTORE_CONNECT_KEY_ID` | `APP_STORE_CONNECT_API_KEY_ID` | Yes |
| `appstore_connect_issuer_id` | `APPSTORE_CONNECT_ISSUER_ID` | `APP_STORE_CONNECT_API_KEY_ISSUER_ID` | Yes |
| `appstore_connect_private_key_base64` | `APPSTORE_CONNECT_PRIVATE_KEY_BASE64` | `APP_STORE_CONNECT_API_KEY_PATH` (CI, `0600` file) / `APP_STORE_CONNECT_API_KEY_CONTENT` (local) | Yes |
| `match_password` | `MATCH_PASSWORD` | `MATCH_PASSWORD` | Yes |
| `match_ssh_private_key_base64` | `MATCH_SSH_PRIVATE_KEY` | `GIT_SSH_COMMAND` (CI, `0600` file) | Yes (CI only; Macs use developer SSH key) |
| `apple_team_id` | `APPLE_TEAM_ID` | `APPLE_TEAM_ID` | Optional (inferred from `match`) |
| — | `MATCH_KEYCHAIN_PASSWORD` | `MATCH_KEYCHAIN_PASSWORD` | Optional (CI generates an ephemeral random password per run) |

### Why an `ios-release` Environment Rather Than Organization Secrets

`cafecito-games` holds `APPSTORE_CONNECT_KEY_ID`, `APPSTORE_CONNECT_ISSUER_ID`, and `APPSTORE_CONNECT_PRIVATE_KEY_BASE64` as organization secrets, but their visibility is **Private repositories**. This repository is public, so GitHub never exposes those secrets to it and every credential resolves to an empty string. The organization holds no `MATCH_PASSWORD` or `MATCH_SSH_PRIVATE_KEY` at all, because the other Cafecito macOS repositories sign with `.p12` certificates instead of `match`.

Both iOS workflows therefore pin `environment: ios-release` and read the signing material from that environment's secrets, matching how the public `cafecito-games/storefront` and `cafecito-games/vox` repositories each keep a `macos-release` environment. Environment secrets take precedence over repository and organization secrets of the same name, and the environment can additionally carry required reviewers or a branch policy, which is worth enabling given that `workflow_dispatch` on a public repository is reachable by every account with write access.

In CI, private keys (`asc_api_key.p8` and `match_deploy_key`) are written only to mode-`0600` files inside `$RUNNER_TEMP`, masked via `::add-mask::`, and deleted in an `if: always()` cleanup step. Locally, `ios/scripts/with-ios-secrets.sh` keeps the API key in memory via `APP_STORE_CONNECT_API_KEY_CONTENT` and scrubs unrelated `/client/ios` keys and Infisical tokens before `exec`ing Fastlane.

## Monthly Signing Canary & Alert Response

Because `.github/workflows/ios.yml` is path-filtered to save macOS runner minutes, an expiring Apple Distribution certificate or provisioning profile can go unnoticed during server-only development.

`.github/workflows/ios-signing-canary.yml` closes that gap:

- **Schedule:** runs monthly on the 1st at 09:00 UTC (`0 9 1 * *`) and supports manual `workflow_dispatch`.
- **Checks:** runs `fastlane ios match_appstore readonly:true` followed by `fastlane ios build readonly:true` (signed Release archive and `.ipa` export without uploading to TestFlight).
- **Alerting:** on failure, opens (or comments on an existing open) GitHub issue titled **`iOS signing canary failed`** with label `ios`, linking to the failed run and this runbook.

### Triage Checklist When the Canary Fails

1. **Open the failed workflow run** linked in the issue and inspect which step failed:
   - `Select Xcode for App Store SDK floor`: Apple raised `MIN_IOS_SDK_VERSION` or the `macos-26` runner image changed Xcode paths. Verify installed `/Applications/Xcode*.app` versions.
   - `Prepare Apple signing credentials`: Infisical OIDC identity trust, Universal Auth secret, or direct GitHub Actions secrets expired or were renamed. A report that every credential is missing usually means the `ios-release` environment secrets were removed, or the job lost its `environment: ios-release` declaration and fell back to organization secrets this public repository cannot read.
   - `Sync App Store signing material (read-only)`:
     - SSH auth error -> `MATCH_SSH_PRIVATE_KEY` deploy key on `cafecito-games/ios-certificates` was revoked or rotated.
     - OpenSSL decrypt error -> `MATCH_PASSWORD` mismatch.
     - `401 Unauthorized` from App Store Connect -> API key revoked or lacks permissions.
     - Expired/missing profile or certificate -> follow the renewal steps below.
   - `Build signed Release IPA (no upload)`:
     - Code signing error (`Provisioning profile ... doesn't include ...` or `expired`) -> profile or certificate needs renewal.
     - Swift compilation / XcodeGen error -> check recent `ios/` or `sdk/swift/` commits on `main`.
2. **Remediate** using the relevant renewal procedure below.
3. **Verify green:** manually trigger **Actions -> iOS Signing Canary -> Run workflow** and confirm it succeeds.
4. **Close** the `iOS signing canary failed` issue with a brief note of the root cause and new expiry date.

## Renewal Procedures

### Renewing or Refreshing the Provisioning Profile Only

Use this when the App Store provisioning profile expired or was invalidated after an App ID capability change, while the Apple Distribution certificate is still valid:

```sh
task ios:match:refresh
```

This runs `fastlane ios refresh_profile` (`match(type: "appstore", readonly: false, force: true)`) for `games.cafecito.platform.boveda` and commits the refreshed profile to `cafecito-games/ios-certificates`.

### Renewing an Expiring Apple Distribution Certificate

> **Warning:** `cafecito-games/ios-certificates` is shared across Cafecito Games iOS apps (including Observe and Boveda). Do **not** run `fastlane match nuke distribution` without coordinating across every app that shares the team's Apple Distribution certificate — revoking the active distribution certificate invalidates every app's App Store provisioning profile until regenerated.

1. Check the remaining Apple Distribution certificate slots in **Apple Developer Portal -> Certificates** (Apple allows up to two active Apple Distribution certificates per team).
2. If a slot is available (zero-downtime rotation):
   - Create/refresh the certificate and Boveda profile via `match` from a maintainer Mac with write access to `cafecito-games/ios-certificates`:
     ```sh
     (cd ios && ./scripts/with-ios-secrets.sh fastlane match appstore --readonly=false --force)
     ```
   - Regenerate App Store profiles for any other Cafecito apps in `cafecito-games/ios-certificates` so all apps reference the new certificate, then revoke the old expiring certificate once every app's canary passes.
3. If both certificate slots are full:
   - Schedule a brief maintenance window, revoke only the oldest/expired Apple Distribution certificate in Apple Developer Portal, then run `task ios:match:refresh` in each affected repository (Boveda, Observe, etc.) to re-sign their profiles against the new certificate.
4. Verify with `task ios:match:readonly` locally and by dispatching `.github/workflows/ios-signing-canary.yml` in GitHub Actions.

### Rotating the App Store Connect API Key or `ios-certificates` Deploy Key

1. Create the replacement key (new App Store Connect API Key or new read-only SSH deploy key on `cafecito-games/ios-certificates`).
2. Update the corresponding secret in Infisical (`prod` `/client/ios`) and in the `ios-release` environment's secrets.
3. Dispatch **iOS Signing Canary** to confirm CI authenticates with the new key.
4. Revoke the old API key in App Store Connect or delete the old deploy key from `cafecito-games/ios-certificates`.

# Boveda iOS Client

Date: 2026-12-08
Status: Approved design, not yet implemented
Sub-project: 3 of 3
Depends on: `2026-12-08-monorepo-restructure-design.md`,
`2026-12-08-huma-openapi-migration-design.md`

## Purpose

A native iOS and iPadOS client for Boveda with full parity to the CLI, apart
from two deliberately excluded operations. It fetches and writes secrets on
demand, browses folders and version history, and carries the admin surface for
projects, environments, identities and audit.

Minimum deployment target iOS 27. Swift 6.2 with strict concurrency. Swift
Testing for unit tests. Distribution through TestFlight via Fastlane.

## Mockups

Every screen in this document is mocked up in `docs/design/ios-mockups/`, one
artboard per screen, with a README mapping files to screens and listing the
design tokens. Those files are the design's source of truth; this document
describes behaviour and architecture.

## Decisions

Each of these was settled during design; the rationale is recorded because the
reasoning matters more than the choice.

| Decision | Rationale |
| --- | --- |
| Full CLI parity, except rekey and restore | Rekey re-wraps every DEK and restore overwrites the live vault. Both are irreversible, and a mistap on a phone is unrecoverable. They are not implemented at all, so no code path reaches them. |
| Universal Auth with QR enrollment | The only human-usable path. OIDC needs an IdP that does not exist yet; typing a client secret on a phone is unacceptable. |
| Dedicated per-device identity | `boveda-ios-<device>` with its own client secret and policies, so revoking a lost phone does not disturb the laptop's credential. |
| Single HTTPS base URL behind a reverse proxy | Two plaintext listeners cannot be reached from iOS without ATS exceptions. A proxy terminating TLS and routing `/v1/admin/*` to `:8444` gives one origin, valid certificates, and no pinning code. |
| Metadata cached, values never persisted | Browsing must be fast and work offline; values on disk are the failure mode this app must not have. |
| No offline write queue | A queued write must hold plaintext on disk until it replays, contradicting the line above. Replay also invalidates `expected_version`, forcing either a forgotten `409` or a blind overwrite of whatever CI wrote meanwhile. |
| Colocated in the monorepo | The Swift client is generated from `api/*.openapi.yaml` in this repository. Separate repositories would require pinning a spec revision across repositories and a two-PR dance per API change. |
| Swift SDK in `sdk/swift/`, app in `ios/` | A future macOS or visionOS client shares the SDK without reaching into the iOS app's tree. App-specific design system and feature modules stay under `ios/`. |
| Generated types never leave `BovedaAPI` | A description change becomes a compile error in one mapping file, and domain types can enforce redaction in ways a generator cannot. |
| iPhone and iPad only | Mac, widgets and watchOS are each a separate target, pipeline and design pass, for little benefit. A widget cannot display anything a secrets client holds. |

## Repository layout

Within the monorepo established by sub-project 1:

```
api/
  workload.openapi.yaml · admin.openapi.yaml · testdata/fixtures/
sdk/swift/                        # BovedaKit — shared Swift SDK
  Package.swift
  Sources/
    BovedaCore/                   # domain types, repository protocols
    WorkloadClient/               # generated; openapi.yaml symlink + generator config
    AdminClient/                  # generated; openapi.yaml symlink + generator config
    BovedaAPI/                    # transport, middleware, generated-to-domain mapping
    BovedaCredentials/            # Keychain, LocalAuthentication, enrollment
    BovedaCache/                  # SwiftData metadata store
    BovedaTestSupport/            # in-memory fakes
ios/
  Boveda.xcodeproj                # app target: entry point, composition root, assets
  Packages/
    BovedaDesign/                 # design tokens and shared components
    BovedaFeatures/               # FeatureBrowse, FeatureAdmin, FeatureActivity,
                                  # FeatureSettings, FeatureEnrollment
  fastlane/
    Fastfile · Appfile · Matchfile
  Gemfile · .ruby-version
```

No stub `ios/go.mod` is needed. With `server/` and `sdk/go/` as the only Go
modules, `ios/` and `sdk/swift/` sit outside every module and cannot be pulled
into a module zip.

Bundle identifier: `games.cafecito.platform.boveda`.

## Module graph

```
Boveda (app target, composition root)         ios/
  ├── BovedaFeatures ──┬── BovedaCore         ios/Packages → sdk/swift
  │                    └── BovedaDesign       ios/Packages
  ├── BovedaAPI ────────── BovedaCore         sdk/swift
  ├── BovedaCache ──────── BovedaCore         sdk/swift
  └── BovedaCredentials ── BovedaCore         sdk/swift
```

The rule that gives this its value: **feature modules depend on `BovedaCore`
and `BovedaDesign` only.** They never import `BovedaAPI`, `BovedaCache` or
`BovedaCredentials`. They receive repository protocols, and the app target is
the only place that knows which implementation satisfies them.

### BovedaCore

Domain types and protocols. No SwiftUI, no networking, no persistence. This is
the module every other module can depend on, so it must stay free of anything
platform-specific.

Repository protocols, all `Sendable` with `async throws` members:
`SecretsRepository`, `FoldersRepository`, `ProjectsRepository`,
`IdentitiesRepository`, `AuditRepository`, `PolicyRepository`,
`ServerStatusRepository`, `AuthSession`.

Domain types are hand-written rather than generated, including `ProjectRef`,
`EnvironmentRef`, `SecretPath`, `SecretMetadata`, `SecretVersion`,
`PolicyRule`, `Identity`, `AuditEvent`.

#### SecretValue

The one type the generator must not produce:

```swift
public struct SecretValue: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
	private let bytes: [UInt8]

	public var byteCount: Int { bytes.count }
	public var description: String { "SecretValue(\(bytes.count) bytes, redacted)" }
	public var debugDescription: String { description }

	public func withPlaintext<R>(_ body: (String) throws -> R) rethrows -> R
	public func withBytes<R>(_ body: ([UInt8]) throws -> R) rethrows -> R
}
```

It is not `Codable` and not `Encodable`. Consequently every `print`,
`String(describing:)`, `os_log` interpolation, SwiftUI `Text` interpolation and
crash-report dump of this type is safe by construction, not by review. A
generated `String` field offers none of that, which is the main reason generated
types are confined to `BovedaAPI`.

Encoding and decoding mirror `sdk/go`'s `EncodeSecretBytes` and
`DecodeSecretBytes`: UTF-8 when the bytes are valid UTF-8, base64 otherwise.
Byte-exactness is verified against the committed fixtures.

### BovedaAPI

Two generated clients in two targets, `WorkloadClient` and `AdminClient`,
produced by the `swift-openapi-generator` SwiftPM build plugin. Generation
happens at build time; generated sources are not committed.

The plugin requires the document and its `openapi-generator-config.yaml` to sit
inside the target's own source directory, which conflicts with the single source
of truth living at the repository root. Rather than copying the documents — which
would reintroduce exactly the drift this whole design exists to prevent — each
target holds a **committed symlink**:

```
sdk/swift/Sources/WorkloadClient/
  openapi.yaml -> ../../../../api/workload.openapi.yaml
  openapi-generator-config.yaml
sdk/swift/Sources/AdminClient/
  openapi.yaml -> ../../../../api/admin.openapi.yaml
  openapi-generator-config.yaml
```

Git tracks symlinks, and the generator resolves them, so the committed root
documents remain the only copy. If a future generator release rejects symlinks,
the fallback is a `task ios:gen` step that copies the documents and a CI check
that the copies match — strictly worse, so the symlink is tried first.

Each target generates only `types` and `client` (no server stubs), under
distinct Swift module names so the duplicate schema types the two documents
share cannot collide.

Alongside them, hand-written code that the generator does not provide:

- **`BovedaTransport`**, a `ClientTransport` over `URLSession` that captures the
  `request_id` response header for diagnostics.
- **`AuthenticationMiddleware`**, a `ClientMiddleware` that asks `TokenStore`
  for a valid token and sets `Authorization`.
- **`RetryMiddleware`**, retrying `429` and `5xx` with exponential backoff and
  jitter, and never retrying a non-idempotent operation.
- **Mapping functions** converting generated types to `BovedaCore` domain types,
  and generated error payloads to `BovedaError`.

Operation IDs chosen in sub-project 2 become the generated method names, so the
mapping layer reads as `getSecret`, `putSecret`, `rollbackSecret`.

### Concurrency

Swift 6.2, `SWIFT_STRICT_CONCURRENCY=complete` across all targets.
`BovedaFeatures` and `BovedaDesign` enable `defaultIsolation(MainActor.self)`,
so view models are main-actor without annotation noise. `BovedaAPI`,
`BovedaCache` and `BovedaCredentials` are explicitly `nonisolated`.

`actor TokenStore` owns the access token and its renewal. It must perform
**single-flight** refresh: when several concurrent requests find an expired
token, exactly one login or renewal is issued and the rest await its result.
This is the one piece of genuinely subtle concurrency in the app and it gets a
dedicated test with 100 concurrent callers asserting a single login.

Renewal uses `/v1/auth/token/renew` while within `max_expires_at`, and falls
back to a full `/v1/auth/universal/login` beyond it. Both `expires_at` and
`max_expires_at` from `TokenResponse` are honoured.

## Credentials and enrollment

### Storage

The client secret is stored as a Keychain generic password with:

- `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` — never syncs to iCloud, never
  restored to another device.
- A `SecAccessControl` requiring `.biometryCurrentSet` — enforced by the Secure
  Enclave, and invalidated when a face or fingerprint is added.

The Secure Enclave stores keys, not arbitrary data, so the secret itself does
not live inside it; the Enclave enforces the access control on the Keychain
item. The access token lives only in `TokenStore`'s memory and is never written
to disk.

### Enrollment

A new CLI command in this repository, `boveda identity provision --qr`,
creates a device identity and renders an enrollment payload as a terminal QR
code:

```json
{
  "v": 1,
  "url": "https://boveda.example.ts.net",
  "identity_id": "...",
  "client_id": "...",
  "client_secret": "...",
  "name": "boveda-ios-christians-iphone"
}
```

The app scans it once in `FeatureEnrollment`, verifies reachability with
`/v1/healthz`, performs a first login, stores the secret, and discards the
payload.

The QR code is itself a bearer credential for as long as the client secret is
valid. The command therefore prints to the terminal only, warns against
screenshots, and supports `--secret-ttl` to expire the minted client secret
itself (after which the device must be re-enrolled). Rotation
is re-enrollment: provision a new secret, revoke the old one.

Because the identity is per-device, losing the phone is contained:
`boveda identity revoke-tokens` kills live tokens immediately and revoking its
client secret prevents new ones, with no effect on any other credential.

## Data layer

### Cache

`BovedaCache` holds SwiftData models for `CachedProject`, `CachedEnvironment`,
`CachedFolder` and `CachedSecretMetadata`. The metadata model carries name,
path, version, content type, notes, byte length, SHA256, timestamps and
authors — the same projection as `SecretMetadata` in `server/internal/model`.

There is no value property on any cached model, and that is enforced by a test
that reflects over the SwiftData schema and fails if any property name or type
could carry a secret value. A convention would not survive a year of changes.

The store file is created with `NSFileProtectionComplete` and excluded from
device backups.

### Composition

`CachingSecretsRepository` decorates the remote repository: cached metadata is
returned immediately, revalidation follows and republishes, and values always
pass straight through without being written anywhere.

The cache is purged on sign-out, on credential invalidation, and on removal of a
server profile.

### Offline behaviour

Browsing works from cache. The editor is disabled with a banner explaining why.
Editor drafts are not persisted either, for the same reason: if the app is
terminated mid-edit, the typed value is gone.

## Navigation and screens

The chosen model is a global context switcher with four tabs.

`@Observable AppContext` holds the selected project and environment. These are
the two header chips, and they are global app state rather than navigation
state — matching the CLI, where `--project` and `--env` are flags. The selection
persists in `UserDefaults`; slugs are not sensitive.

iPhone uses `TabView` with a `NavigationStack` per tab. iPad uses
`NavigationSplitView` with projects and environments in the sidebar, and the
header chips collapse away.

### Tabs

**Browse** — folder and secret list for the current context, inline scoped
search, breadcrumb, create secret and create folder.

**Admin** — projects, environments, identities, client secrets, policy check,
OIDC claim simulation, backup export.

**Activity** — audit query with filters over identity, action, project,
environment and time range.

**Settings** — server profiles, current identity and effective policies,
token expiry, revoke this device, server status and health, diagnostics.

### Secret detail

Masked by default. Revealing requires biometric authentication. Copying uses
`UIPasteboard` with an expiration date and `localOnly: true`, so the value does
not travel to a Mac via Universal Clipboard and clears itself.

Values are cleared whenever `scenePhase` leaves `.active`, which also keeps them
out of the app-switcher snapshot.

Version history lists versions from `listSecretVersions` with byte length,
SHA256 and author. Rollback requires explicit confirmation.

### Writes and conflicts

The editor sends `expected_version`, so two writers cannot silently overwrite
one another. On `409`, the app shows what the current version looks like
alongside the pending edit rather than offering a blind overwrite.

Content type, notes and `create_folders` are exposed. Base64 values are
indicated as such and shown as byte length, not as text.

### Destructive operations

Deleting a project, environment, folder, secret or identity, and exporting a
backup, each require biometric authentication. Deleting a project or environment
additionally requires typing its slug.

Backup export streams to the share sheet and never touches app storage.

Rekey and restore are not implemented.

## Parity matrix

| API operation | Location in app |
| --- | --- |
| `healthz`, `readyz` | Settings, server diagnostics |
| `auth/universal/login`, `auth/token/renew` | Internal, `TokenStore` |
| `auth/token/revoke` | Settings, revoke this device |
| `auth/whoami` | Settings, identity and effective policies |
| `auth/oidc/login` | Not used in v1; `AuthSession` leaves room for it |
| folders list, create, delete | Browse |
| secrets list, get, put, delete | Browse, secret detail, editor |
| secret versions | Secret detail, history |
| secret rollback | Secret detail, history, with confirmation |
| `admin/status` | Settings, server |
| projects list, create, get, update, delete | Admin, projects |
| environments create, delete | Admin, project detail |
| identities list, create, get, update, delete | Admin, identities |
| identity client secrets create, revoke | Admin, identity detail, credentials |
| identity revoke tokens | Admin, identity detail |
| `admin/policies/check` | Admin, policy check |
| `admin/oidc/simulate` | Admin, OIDC simulator |
| `admin/audit` | Activity |
| `admin/backup` | Admin, export backup, gated, share sheet only |
| `admin/rekey` | **Excluded** |
| `admin/restore` | **Excluded** |

## Error handling

`BovedaError` in `BovedaCore` maps the API's `code` field to presentable cases:
`notFound`, `unauthorized`, `forbidden(reason:)`, `conflict(currentVersion:)`,
`rateLimited(retryAfter:)`, `networkUnavailable`, `serverUnavailable`,
`credentialInvalidated`, `transport(underlying:)`.

Policy denials carry the evaluator's own reason string. Surfacing "identity is
restricted to private listener (network_scope=private_only)" is substantially
more useful than "Forbidden", and that text already exists in
`server/internal/policy/evaluator.go`.

`credentialInvalidated` — a `401` that survives a refresh, or a Keychain item
invalidated by a biometric enrolment change — routes to re-enrollment rather
than to a retry loop.

No error message, log line or diagnostic bundle may contain a secret value, a
bearer token, or a client secret. `SecretValue`'s redacted `description` makes
the first structurally impossible; the token and client secret are wrapped in
equivalent types for the same reason.

## Testing

Swift Testing throughout, with `@Test`, `@Suite` and parameterized cases.
XCUITest is used for exactly one smoke flow — enroll, browse, reveal — driven by
a fake transport.

`BovedaTestSupport` provides in-memory conformances to every repository
protocol. Tests use those fakes rather than mocking frameworks.

| Concern | Test |
| --- | --- |
| Cross-language contract | Decode `api/testdata/fixtures/*.json` through the generated types and assert the mapped domain values |
| Byte exactness | Round-trip UTF-8 and binary values through encode and decode, compared byte for byte |
| Token refresh | 100 concurrent callers against an expired token yield exactly one login |
| Token lifetime | Renewal within `max_expires_at`, full re-login beyond it |
| Redaction | `SecretValue` reflection and interpolation tests asserting no plaintext appears |
| Cache schema | Reflection over the SwiftData schema asserting no property can hold a value |
| Cache purge | Sign-out, credential invalidation and profile removal each empty the store |
| Conflict handling | A `409` surfaces the conflict and never retries with the version dropped |
| Offline | Reads served from cache, writes rejected, no plaintext written |
| Policy denial | Evaluator reason strings reach the presentation layer intact |

The contract test is the important one. Code generation guarantees the client
matches the description; it cannot guarantee the description matches what the
server emits. The fixtures produced in sub-project 2 close that gap.

## Build, signing and distribution

### Code generation

Per-target `openapi-generator-config.yaml` files configure the SwiftPM plugin
against the symlinked documents. Generation is a build step, so a stale client
is not representable. CI additionally asserts the documents are unchanged
relative to `task openapi` output, which is the same gate sub-project 2
installs.

### Fastlane

Apple Developer Program membership exists; nothing is configured for this app.
The spec therefore includes creating the bundle identifier
`games.cafecito.platform.boveda`, the App Store Connect app record, an App Store
Connect API key, and a new private certificates repository
`cafecito-games/apple-certificates` for `match`.

Lanes:

| Lane | Behaviour |
| --- | --- |
| `setup_signing` | `match` for development and App Store profiles; `readonly: true` in CI |
| `test` | `scan` on simulator, all Swift Testing suites |
| `beta` | `gym` then `pilot` to TestFlight |
| `bump` | Marketing version bump |

The App Store Connect API key is injected from environment variables populated
by GitHub Actions secrets and is never committed. `match` runs read-only in CI
so the certificates repository cannot be mutated by a build.

Build numbers derive from `latest_testflight_build_number + 1`. Commit count is
unsuitable here because it advances for server-only work in this monorepo.

### Continuous integration

`ios.yml`, path-filtered to `ios/**`, `sdk/swift/**` and `api/*.openapi.yaml`,
so macOS runners — billed at roughly ten times the Linux rate — do not fire for
server changes. It runs `fastlane test`. The `beta` lane triggers on tags
matching `ios-*`.

Path-filtering creates a trap that sub-project 1 addresses with
`ios-signing-canary.yml`: Apple distribution certificates and provisioning
profiles expire annually, and because `ios.yml` only runs when the app changes,
an expired credential stays invisible until someone next touches `ios/` — where
it then looks like the app broke. The canary runs monthly and opens an issue, and
`docs/runbooks/ios-signing.md` records credential ownership, storage and
renewal.

Release tags are `ios-1.0.0` without a leading `v`. A tag of the form
`ios/v1.0.0` would be interpreted by the Go toolchain as a version of a nested
module at `ios/`, which is confusing and serves no purpose.

The root `Taskfile.yml` gains an `ios:*` namespace alongside `server:*` and
`sdk:go:*`, delegating to Fastlane and skipped on non-Darwin hosts. `task ci`
remains Go-only.

## Risks

| Risk | Mitigation |
| --- | --- |
| A lost phone holds a credential that can read and write secrets and reach the admin surface | Per-device identity, biometric-gated Keychain item, short token TTL, one-command revocation, and rekey and restore absent entirely |
| A client secret delivered by QR is a bearer credential | Terminal-only rendering, optional `--secret-ttl` credential expiration, screenshot warning, rotation by re-enrollment |
| Minting a client secret in-app displays plaintext on a phone screen | Biometric gate, reveal-once presentation, QR hand-off instead of copy and paste |
| Backup export places an encrypted vault copy on a phone | Biometric gate, share sheet only, never written to app storage |
| A secret value reaching a log or crash report | `SecretValue` cannot be encoded or interpolated; redaction tests |
| Description and server drift | Fixture contract tests plus the `task openapi` CI gate |
| macOS runner cost in a monorepo | Path-filtered workflow |
| Xcode project file merge conflicts | Logic lives in SwiftPM packages; the project file changes rarely |

## Sequence

1. Scaffold `sdk/swift/` and `ios/`: `Package.swift`, Xcode project, empty
   targets, `Gemfile`, strict concurrency settings. CI builds and runs an empty
   test suite.
2. `BovedaCore`: domain types, `SecretValue`, repository protocols,
   `BovedaError`. Redaction and byte-exactness tests.
3. `BovedaAPI`: generator plugin wiring, transport, middleware, mapping layer.
   Fixture contract tests.
4. `BovedaCredentials` and `TokenStore`: Keychain storage, biometric gating,
   single-flight refresh, QR enrollment. Concurrency tests.
5. `boveda identity provision --qr` in the Go CLI.
6. `BovedaCache`: SwiftData models, caching decorator, purge. Schema and purge
   tests.
7. `BovedaDesign` and the Browse tab: context switcher, folder and secret list,
   secret detail with masking and reveal, editor with conflict handling, version
   history and rollback.
8. Activity tab: audit query and filters.
9. Admin tab: projects, environments, identities, client secrets, policy check,
   OIDC simulation, backup export, gated destructive actions.
10. Settings tab: server profiles, whoami and policies, revoke device,
    diagnostics.
11. iPad adaptation: `NavigationSplitView`, sidebar, chip collapse.
12. Fastlane and TestFlight: bundle identifier, app record, API key, `match`,
    lanes, `ios.yml`, first TestFlight build.

Steps 1 to 6 have no user-visible output; step 7 is the first runnable app.

## Acceptance criteria

- [ ] `ios/` and `sdk/swift/` lie outside every Go module, so no module zip
      can contain them.
- [ ] Every operation in the parity matrix is reachable, except the two marked
      excluded, for which no code path exists.
- [ ] All targets build with strict concurrency complete and no warnings.
- [ ] Generated sources are not committed and the client builds from the
      committed documents.
- [ ] Fixture contract tests pass for every committed fixture.
- [ ] Single-flight refresh test passes with 100 concurrent callers.
- [ ] Cache schema test proves no cached model can hold a secret value.
- [ ] Redaction tests prove no plaintext reaches a description or log.
- [ ] Secret values clear when `scenePhase` leaves `.active`.
- [ ] Clipboard copies expire and do not sync off-device.
- [ ] Destructive operations require biometric authentication; project and
      environment deletion additionally require typing the slug.
- [ ] Offline reads work from cache; offline writes are refused with no
      plaintext written.
- [ ] `fastlane test` passes in CI on a path-filtered macOS runner.
- [ ] The signing canary runs on schedule and opens an issue on failure.
- [ ] `fastlane beta` produces an installable TestFlight build on iPhone and
      iPad.

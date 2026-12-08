# Boveda iOS — screen mockups

Source for the iOS and iPadOS client mockups that accompany
`docs/superpowers/specs/2026-12-08-ios-client-design.md`.

Each `.dc.html` file is one artboard: a self-contained screen. `canvas.json`
is the index, giving each artboard its frame position, size and title, plus the
row headings.

Live canvas: <https://claude.ai/artifact/GRQGb4E8XFVL8hnTFFxJZh>

## These files do not render in a plain browser

The artboards use a Design-canvas component format (`<x-dc>`, `<sc-for>`,
`<sc-if>`, `{{holes}}`) that needs the canvas runtime, which is not vendored
here. Opening one directly shows unstyled markup.

They are committed as the **authoritative, diffable source** of the design,
versioned alongside the spec, so a change to a screen shows up in review as a
readable diff. To view or edit them, use the canvas linked above. To review
layout decisions without opening it, read the file: layout is plain inline CSS
on flex containers, and all sample content is in the `renderVals()` block at
the bottom.

## Screens

Device frames are 390×844 (iPhone) and 1194×834 (iPad).

### 1 · Enrollment

| File | Screen |
| --- | --- |
| `Welcome.dc.html` | No server configured; points at `boveda identity provision --qr` |
| `ScanCode.dc.html` | QR scanner, with the warning that the code is a bearer credential |
| `ConfirmEnroll.dc.html` | Parsed payload and effective policies from `whoami`, before storing the credential |

### 2 · Browse and secrets

| File | Screen |
| --- | --- |
| `Main.dc.html` | Browse: context chips, folder and secret list |
| `ContextSwitcher.dc.html` | Project and environment switcher sheet |
| `SearchResults.dc.html` | Scoped search; states that values are never indexed |
| `SecretMasked.dc.html` | Secret detail, masked, with metadata |
| `SecretRevealed.dc.html` | Revealed after biometric auth, with auto-hide countdown |
| `SecretEditor.dc.html` | Editor showing `expected_version` and encoding toggle |
| `VersionHistory.dc.html` | Version timeline with rollback |

### 3 · Edge states

These four drive the data-layer decisions and are the most load-bearing
screens in the set.

| File | Screen |
| --- | --- |
| `WriteConflict.dc.html` | 409: server version beside the pending edit, no blind-overwrite default |
| `PolicyDenied.dc.html` | 403 carrying the policy evaluator's own reason string |
| `OfflineReadOnly.dc.html` | Cached metadata, writes refused, with the reason stated on screen |
| `DangerConfirm.dc.html` | Destructive confirm: consequences, type-the-slug, biometric auth |

### 4 · Admin

| File | Screen |
| --- | --- |
| `AdminHome.dc.html` | Admin sections, and `rekey`/`restore` listed as deliberately unavailable |
| `ProjectsList.dc.html` | Projects with their environments |
| `ProjectDetail.dc.html` | Project metadata, environments, danger zone |
| `IdentitiesList.dc.html` | Identities filtered by auth type |
| `IdentityDetail.dc.html` | OIDC trust, policies, client secrets, revocation |
| `ClientSecretReveal.dc.html` | Newly minted secret, shown once, with QR hand-off |
| `PolicyCheck.dc.html` | Dry-run evaluation with the rule trace |

### 5 · Activity and settings

| File | Screen |
| --- | --- |
| `ActivityList.dc.html` | Audit events grouped by day, with filters |
| `AuditDetail.dc.html` | Single event; records SHA256 and length, never the value |
| `SettingsHome.dc.html` | Server, device, data and access sections |
| `IdentityPolicies.dc.html` | `whoami` output: identity, token lifetime, effective policies |

### 6 · iPad

| File | Screen |
| --- | --- |
| `IPadBrowse.dc.html` | Three-column split view: project tree, secret list, detail |

## Design tokens

Carried from the TUI palette in `server/internal/tui/styles.go` so the client
and the terminal UI read as the same product.

| Token | Value |
| --- | --- |
| Ground | `#0b1220` |
| Surface | `rgba(255,255,255,0.05)` |
| Hairline | `rgba(255,255,255,0.08)` |
| Text | `#f8fafc` |
| Text secondary | `#94a3b8` |
| Text tertiary | `#64748b` |
| Accent | `#38bdf8` |
| Success | `#34d399` |
| Warning | `#fbbf24` |
| Danger | `#fb7185` |
| Mono | `ui-monospace, SFMono-Regular, Menlo` |

Secret names, paths, versions, digests and policy scopes are always set in the
monospace face; prose and labels are always system sans. That distinction is
load-bearing rather than decorative, and the implementation should keep it.

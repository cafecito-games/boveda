# Verifying and Installing Boveda Releases

Every Boveda server/CLI release (stable `server/vX.Y.Z` -> GitHub Release `vX.Y.Z` and prereleases such as `server/vX.Y.Z-rc.1` -> `vX.Y.Z-rc.1`) publishes independently verifiable cryptographic evidence across all six supported platforms (`darwin`, `linux`, `windows` on `amd64` and `arm64`):

- **Archives**: `boveda_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows)
- **Per-binary SPDX 2.3 JSON SBOMs**: `boveda_<version>_<os>_<arch>.spdx.json`
- **Canonical SHA-256 manifest**: `checksums.txt` containing all 18 entries (6 archives, 6 SBOMs, and 6 uniquely named raw binaries `boveda_<version>_<os>_<arch>[.exe]`)
- **Sigstore keyless signature bundle**: `checksums.txt.sigstore.json` signed with GitHub Actions OIDC (`https://token.actions.githubusercontent.com`) from `cafecito-games/boveda/.github/workflows/release.yml`
- **GitHub Artifact Attestations** (`https://slsa.dev/provenance/v1`): generated for all 6 archives and all 6 raw binaries

All trusted signer policy parameters are defined in one versioned source of truth at [`server/internal/releaseverify/policy.json`](../../server/internal/releaseverify/policy.json). Downloads, manifests, and local verification receipts are treated as untrusted until independently verified.

## Required Independent Dependencies

Install verification tools independently of the `boveda` binary you are verifying. Neither the helper scripts nor manual verification fall back to unsigned installation when a dependency is missing.

- **Required on all platforms**:
  - [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) (v2.6+ or v3.x) — verifies `checksums.txt.sigstore.json` against Fulcio and Rekor
  - [`gh`](https://cli.github.com/) (v2.49+ with `gh attestation verify`) — verifies GitHub SLSA provenance attestations for both the archive and the extracted binary
- **Additional POSIX dependencies** (`scripts/install-verified.sh`):
  - `bash`, `curl`, `jq`, `openssl`, `tar` (or `unzip` for `.zip`), and `sha256sum` or `shasum`
- **Additional Windows dependencies** (`scripts/install-verified.ps1`):
  - PowerShell 5.1+ or PowerShell 7+ (built-in .NET `X509Certificate2`, `System.IO.Compression.ZipFile`, and `Get-FileHash`)

## Trusted Verifier Policy

| Field | Trusted Value |
| --- | --- |
| Repository | `cafecito-games/boveda` |
| Signer workflow | `cafecito-games/boveda/.github/workflows/release.yml` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Certificate identity regexp | `^https://github\.com/cafecito-games/boveda/\.github/workflows/release\.yml@refs/(heads/main\|tags/server/v.+)$` |
| Attestation predicate type | `https://slsa.dev/provenance/v1` |
| Runner requirement | GitHub-hosted (`--deny-self-hosted-runners`) |

## Step 1: Resolve and Inspect the Target Version and Commit SHA

The verifier requires explicit version, platform, and release commit SHA so a mutable tag or wrong revision cannot slip past verification:

```sh
# Inspect the release tag and its exact peeled git commit SHA before installing:
VERSION="0.5.0"            # e.g. 0.5.0 or 0.5.0-rc.1 (no leading v)
COMMIT="$(gh api "repos/cafecito-games/boveda/git/ref/tags/server/v${VERSION}" --jq '.object.sha')"
OBJ_TYPE="$(gh api "repos/cafecito-games/boveda/git/ref/tags/server/v${VERSION}" --jq '.object.type')"
if [ "$OBJ_TYPE" = "tag" ]; then
  COMMIT="$(gh api "repos/cafecito-games/boveda/git/tags/${COMMIT}" --jq '.object.sha')"
fi
printf 'Release v%s -> commit %s\n' "$VERSION" "$COMMIT"
```

Review the commit on `https://github.com/cafecito-games/boveda/commit/<COMMIT>` before passing `--commit "$COMMIT"`.

## Verified Install Using the Reviewed Helper Scripts

### POSIX (macOS and Linux)

Inspect [`scripts/install-verified.sh`](../../scripts/install-verified.sh) from a checked-out commit (or pinned commit SHA) and run it with explicit `--version`, `--os`, `--arch`, and `--commit`:

```sh
./scripts/install-verified.sh \
  --version "v${VERSION}" \
  --os linux \
  --arch amd64 \
  --commit "${COMMIT}" \
  --install-dir /usr/local/bin
```

For macOS Apple Silicon, pass `--os darwin --arch arm64`. Use `--verify-only` to verify downloaded or local `--asset-dir` files without installing.

If any check fails (missing tool, signature mismatch, wrong workflow/issuer/commit, malformed or duplicate `checksums.txt`, unsafe archive entry, or digest mismatch), the script exits non-zero before extraction or replacement, leaving any existing `/usr/local/bin/boveda` completely untouched.

### Windows (PowerShell)

Inspect [`scripts/install-verified.ps1`](../../scripts/install-verified.ps1) and run it with explicit `-Version`, `-OS`, `-Arch`, and `-Commit`:

```powershell
$Version = "0.5.0"
$Ref = gh api "repos/cafecito-games/boveda/git/ref/tags/server/v$Version" | ConvertFrom-Json
$Commit = if ($Ref.object.type -eq "tag") {
  (gh api "repos/cafecito-games/boveda/git/tags/$($Ref.object.sha)" | ConvertFrom-Json).object.sha
} else {
  $Ref.object.sha
}

.\scripts\install-verified.ps1 `
  -Version "v$Version" `
  -OS windows `
  -Arch amd64 `
  -Commit $Commit `
  -InstallDir "$env:LOCALAPPDATA\Programs\boveda"
```

For Windows ARM64, pass `-Arch arm64`. Use `-VerifyOnly` to verify without installing.

## Manual Verification and Installation Commands

### POSIX (macOS and Linux)

```sh
VERSION="0.5.0"
COMMIT="<40-char-lowercase-git-commit-sha>"
OS="linux"      # darwin | linux
ARCH="amd64"    # amd64 | arm64
ARCHIVE="boveda_${VERSION}_${OS}_${ARCH}.tar.gz"
SBOM="boveda_${VERSION}_${OS}_${ARCH}.spdx.json"
RAW_BIN="boveda_${VERSION}_${OS}_${ARCH}"
BASE="https://github.com/cafecito-games/boveda/releases/download/v${VERSION}"

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
cd "$WORKDIR"

# 1. Download archive, SBOM, checksums manifest, and Sigstore bundle.
curl -fsSLO --proto '=https' --tlsv1.2 "${BASE}/${ARCHIVE}"
curl -fsSLO --proto '=https' --tlsv1.2 "${BASE}/${SBOM}"
curl -fsSLO --proto '=https' --tlsv1.2 "${BASE}/checksums.txt"
curl -fsSLO --proto '=https' --tlsv1.2 "${BASE}/checksums.txt.sigstore.json"

# 2. Verify checksums.txt keyless Sigstore signature and workflow identity.
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp '^https://github\.com/cafecito-games/boveda/\.github/workflows/release\.yml@refs/(heads/main|tags/server/v.+)$' \
  checksums.txt

# 3. Verify downloaded archive and SBOM against the signed manifest.
grep -E "  (${ARCHIVE}|${SBOM})$" checksums.txt | sha256sum -c -
# macOS alternative:
# grep -E "  (${ARCHIVE}|${SBOM})$" checksums.txt | shasum -a 256 -c -

# 4. Verify GitHub build provenance attestation for the archive (pinning commit).
gh attestation verify "${ARCHIVE}" \
  --repo cafecito-games/boveda \
  --signer-workflow cafecito-games/boveda/.github/workflows/release.yml \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  --source-digest "${COMMIT}" \
  --deny-self-hosted-runners

# 5. Inspect archive entries before extraction (confirm only flat regular files: LICENSE, README.md, boveda).
tar -tvzf "${ARCHIVE}"
mkdir -m 0700 extract
tar -xzf "${ARCHIVE}" -C extract boveda

# 6. Verify extracted binary digest against the uniquely named raw binary entry in checksums.txt.
EXPECTED_BIN_SHA="$(awk -v s="${RAW_BIN}" '$2 == s { print $1 }' checksums.txt)"
ACTUAL_BIN_SHA="$(sha256sum extract/boveda | awk '{ print $1 }')" # macOS: shasum -a 256
[ -n "$EXPECTED_BIN_SHA" ] && [ "$ACTUAL_BIN_SHA" = "$EXPECTED_BIN_SHA" ]

# 7. Verify GitHub build provenance attestation for the extracted binary (pinning commit).
gh attestation verify extract/boveda \
  --repo cafecito-games/boveda \
  --signer-workflow cafecito-games/boveda/.github/workflows/release.yml \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  --source-digest "${COMMIT}" \
  --deny-self-hosted-runners

# 8. Atomically install into /usr/local/bin.
sudo install -m 0755 extract/boveda /usr/local/bin/.boveda.new
sudo mv -f /usr/local/bin/.boveda.new /usr/local/bin/boveda
```

### Windows (PowerShell)

```powershell
$Version = "0.5.0"
$Commit  = "<40-char-lowercase-git-commit-sha>"
$Arch    = "amd64"  # amd64 | arm64
$Archive = "boveda_${Version}_windows_${Arch}.zip"
$Sbom    = "boveda_${Version}_windows_${Arch}.spdx.json"
$RawBin  = "boveda_${Version}_windows_${Arch}.exe"
$Base    = "https://github.com/cafecito-games/boveda/releases/download/v$Version"

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("boveda-manual-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
Push-Location $WorkDir
try {
  # 1. Download release evidence.
  foreach ($File in @($Archive, $Sbom, "checksums.txt", "checksums.txt.sigstore.json")) {
    Invoke-WebRequest -Uri "$Base/$File" -OutFile $File -UseBasicParsing
  }

  # 2. Verify checksums.txt keyless Sigstore signature.
  cosign verify-blob `
    --bundle checksums.txt.sigstore.json `
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" `
    --certificate-identity-regexp '^https://github\.com/cafecito-games/boveda/\.github/workflows/release\.yml@refs/(heads/main|tags/server/v.+)$' `
    checksums.txt

  # 3. Parse checksums.txt and verify archive and SBOM SHA-256 digests.
  $Map = @{}
  foreach ($Line in (Get-Content checksums.txt)) {
    $Parts = $Line -split '  ', 2
    if ($Map.ContainsKey($Parts[1])) { throw "Duplicate checksum subject: $($Parts[1])" }
    $Map[$Parts[1]] = $Parts[0]
  }
  if ((Get-FileHash $Archive -Algorithm SHA256).Hash.ToLower() -ne $Map[$Archive]) { throw "Archive SHA-256 mismatch" }
  if ((Get-FileHash $Sbom -Algorithm SHA256).Hash.ToLower() -ne $Map[$Sbom]) { throw "SBOM SHA-256 mismatch" }

  # 4. Verify GitHub provenance attestation for the archive.
  gh attestation verify $Archive `
    --repo cafecito-games/boveda `
    --signer-workflow cafecito-games/boveda/.github/workflows/release.yml `
    --cert-oidc-issuer "https://token.actions.githubusercontent.com" `
    --source-digest $Commit `
    --deny-self-hosted-runners

  # 5. Inspect ZIP entries and extract only boveda.exe.
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $Zip = [System.IO.Compression.ZipFile]::OpenRead((Join-Path $WorkDir $Archive))
  try {
    foreach ($Entry in $Zip.Entries) {
      if ($Entry.FullName -match '[/\\:]' -or $Entry.FullName -like '*..*') { throw "Unsafe zip entry: $($Entry.FullName)" }
    }
    $BinEntry = $Zip.GetEntry("boveda.exe")
    if ($null -eq $BinEntry) { throw "Missing boveda.exe" }
    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($BinEntry, (Join-Path $WorkDir "boveda.exe"), $false)
  } finally {
    $Zip.Dispose()
  }

  # 6. Verify extracted binary SHA-256 and GitHub provenance attestation.
  if ((Get-FileHash "boveda.exe" -Algorithm SHA256).Hash.ToLower() -ne $Map[$RawBin]) { throw "Binary SHA-256 mismatch" }
  gh attestation verify "boveda.exe" `
    --repo cafecito-games/boveda `
    --signer-workflow cafecito-games/boveda/.github/workflows/release.yml `
    --cert-oidc-issuer "https://token.actions.githubusercontent.com" `
    --source-digest $Commit `
    --deny-self-hosted-runners

  # 7. Atomically install into %LOCALAPPDATA%\Programs\boveda.
  $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\boveda"
  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  $Dest = Join-Path $InstallDir "boveda.exe"
  $Tmp  = Join-Path $InstallDir ".boveda.exe.new"
  Copy-Item "boveda.exe" $Tmp -Force
  if (Test-Path $Dest) { [System.IO.File]::Replace($Tmp, $Dest, $null, $true) } else { Move-Item $Tmp $Dest -Force }
} finally {
  Pop-Location
  Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
```

## Verification Receipt Schema (`schema_version: 1`)

After independent verification succeeds, `install-verified.sh`, `install-verified.ps1`, and `releasehelper verify-install` atomically write a mode-`0600` receipt to:

- `${XDG_CONFIG_HOME:-$HOME/.config}/boveda/verification-receipt.json` (POSIX)
- `%USERPROFILE%\.config\boveda\verification-receipt.json` (Windows, or `$env:XDG_CONFIG_HOME\boveda\verification-receipt.json`)

The receipt schema is defined in [`server/internal/releaseverify/receipt.go`](../../server/internal/releaseverify/receipt.go) and includes `schema_version`, `evidence_kind` (`"cached_verification_receipt"`), `policy_schema_version`, `binary_sha256`, `archive_name`, `archive_sha256`, `sbom_name`, `sbom_sha256`, `checksums_sha256`, `os`, `arch`, `repository`, `workflow`, `oidc_issuer`, `certificate_identity`, `tag`, `server_tag`, `version`, `commit`, and `verified_at`.

> **Important:** A receipt is **cached local diagnostic evidence only**. It is never a trust root and does not replace running independent `cosign` and `gh attestation verify` checks when installing or upgrading.

## Rollback

Because the installer performs an atomic file replacement only after all checks pass:

1. **Failed upgrade**: If verification fails during an upgrade, the prior installed binary and prior receipt remain completely untouched — no rollback is required.
2. **Rolling back to a previous release**: Re-run `install-verified.sh` or `install-verified.ps1` with the previous release's explicit `--version` and `--commit` SHA. Verification runs cleanly against the older signed release and atomically replaces the binary and receipt.
3. **Host service rollback**: On hosts managed by `systemd` or `launchd`, restart the service (`sudo systemctl restart boveda` or `sudo launchctl kickstart -k system/games.cafecito.boveda-agent`) after rolling back the binary, and verify `boveda version --json` and `/v1/readyz`.

## What Each Installation Route Does and Does Not Verify

| Install Route | What It Verifies | What It Does NOT Verify |
| --- | --- | --- |
| **Verified release archive** (`install-verified.sh` / `install-verified.ps1` / manual `cosign` + `gh`) | Sigstore keyless signature on `checksums.txt`, Fulcio OIDC issuer/workflow/commit, exact 18-subject manifest, archive & SBOM SHA-256 + SPDX-2.3 content, archive SLSA provenance attestation, safe archive entries, extracted binary SHA-256, and extracted binary SLSA provenance attestation. | Does not verify runtime OS integrity after installation (local receipts are cached evidence only). |
| **Homebrew cask** (`brew install cafecito-games/tap/boveda`) | Homebrew verifies the downloaded `.tar.gz` SHA-256 against the cask formula in `cafecito-games/homebrew-tap` (which Boveda's release pipeline publishes only after pre-promotion verification passes). | Homebrew does **not** run `cosign` or `gh attestation verify` locally, does not verify the GitHub Actions workflow/commit provenance on your machine, and does not write a Boveda verification receipt. If you want local provenance verification, verify the installed Homebrew binary directly with `gh attestation verify "$(readlink -f "$(command -v boveda)")" --repo cafecito-games/boveda --signer-workflow cafecito-games/boveda/.github/workflows/release.yml --deny-self-hosted-runners`. |
| **Docker image** (`ghcr.io/cafecito-games/boveda:vX.Y.Z`) | Container runtime verifies OCI manifest/layer digests against the image digest when pinned by `@sha256:...`. Images are built from the exact verified staged binaries and include buildx SBOM attestations. | Floating tags (`latest`, `X.Y`) are mutable. Pulling a tag does not automatically verify SLSA provenance unless you verify the image digest independently. |
| **`go install` / source builds** | Go verifies module sums via `go.sum` / `sum.golang.org` against the published Go module zip for the source code. | Source builds do **not** match published release binary bytes, do not carry GitHub Actions release attestations or Sigstore checksum bundles, and do not stamp release `ldflags` (`boveda version` reports `dev`). |

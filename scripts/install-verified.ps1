# Copyright (c) 2026 Cafecito Games LLC
# SPDX-License-Identifier: MIT
#
# Verified local installer and verifier for Boveda CLI releases on Windows.
# Requires explicit -Version, -OS/-Arch (or -Platform), and -Commit, and uses
# independently installed `cosign` and `gh` binaries. Fails closed on any
# missing tool, signature mismatch, attestation mismatch, manifest anomaly,
# unsafe archive entry, or digest mismatch without modifying any prior install.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [Parameter(Mandatory = $false)]
    [string]$OS = "",

    [Parameter(Mandatory = $false)]
    [string]$Arch = "",

    [Parameter(Mandatory = $false)]
    [string]$Platform = "",

    [Parameter(Mandatory = $true)]
    [string]$Commit,

    [Parameter(Mandatory = $false)]
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\boveda"),

    [Parameter(Mandatory = $false)]
    [switch]$VerifyOnly,

    [Parameter(Mandatory = $false)]
    [string]$ReceiptPath = "",

    [Parameter(Mandatory = $false)]
    [string]$AssetDir = "",

    [Parameter(Mandatory = $false)]
    [string]$ArchiveBundle = "",

    [Parameter(Mandatory = $false)]
    [string]$BinaryBundle = "",

    [Parameter(Mandatory = $false)]
    [string]$PolicyPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$InstallerVersion = "1"
$ToolName = "boveda-install-verified-ps1/v$InstallerVersion"

# Pinned default verifier policy (kept in lockstep with server/internal/releaseverify/policy.json).
$Policy = [ordered]@{
    schema_version              = 1
    receipt_schema_version      = 1
    project_name                = "boveda"
    repository                  = "cafecito-games/boveda"
    github_host                 = "github.com"
    oidc_issuer                 = "https://token.actions.githubusercontent.com"
    release_workflow            = "cafecito-games/boveda/.github/workflows/release.yml"
    certificate_identity_regexp = '^https://github\.com/cafecito-games/boveda/\.github/workflows/release\.yml@refs/(heads/main|tags/server/v.+)$'
    attestation_predicate_type  = "https://slsa.dev/provenance/v1"
    checksums_filename          = "checksums.txt"
    checksums_bundle_filename   = "checksums.txt.sigstore.json"
    sbom_extension              = ".spdx.json"
}

function Fail([string]$Message) {
    throw "install-verified: ERROR: $Message"
}

function Require-Command([string]$Name) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        Fail "required dependency '$Name' is not installed on PATH (no unsigned fallback)"
    }
}

function Get-LowerSHA256([string]$Path) {
    return (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Decode-Asn1Utf8String([byte[]]$Bytes, [bool]$AllowRawUtf8 = $false) {
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
        return $null
    }
    # DER UTF8String (0x0C) or IA5String (0x16)
    if (($Bytes[0] -eq 0x0C -or $Bytes[0] -eq 0x16) -and $Bytes.Length -ge 2) {
        $lenByte = $Bytes[1]
        $offset = 2
        $length = 0
        if (($lenByte -band 0x80) -eq 0) {
            $length = $lenByte
        } else {
            $numLenBytes = $lenByte -band 0x7F
            if ($numLenBytes -lt 1 -or $numLenBytes -gt 4 -or ($offset + $numLenBytes) -gt $Bytes.Length) {
                return $null
            }
            for ($i = 0; $i -lt $numLenBytes; $i++) {
                $length = ($length -shl 8) -bor $Bytes[$offset + $i]
            }
            $offset += $numLenBytes
        }
        if (($offset + $length) -eq $Bytes.Length) {
            return [System.Text.Encoding]::UTF8.GetString($Bytes, $offset, $length)
        }
    }
    if ($AllowRawUtf8) {
        return [System.Text.Encoding]::UTF8.GetString($Bytes)
    }
    return $null
}

function Verify-SigstoreBundleCertificate([string]$BundleFile, [string]$ExpectedCommit) {
    $bundle = Get-Content -Path $BundleFile -Raw | ConvertFrom-Json
    $certB64 = $null
    if ($bundle.verificationMaterial.PSObject.Properties["certificate"] -and $bundle.verificationMaterial.certificate.rawBytes) {
        $certB64 = $bundle.verificationMaterial.certificate.rawBytes
    } elseif ($bundle.verificationMaterial.PSObject.Properties["x509CertificateChain"] -and $bundle.verificationMaterial.x509CertificateChain.certificates.Count -gt 0) {
        $certB64 = $bundle.verificationMaterial.x509CertificateChain.certificates[0].rawBytes
    }
    if ([string]::IsNullOrWhiteSpace($certB64)) {
        Fail "Sigstore bundle is missing embedded X.509 signing certificate"
    }

    $certBytes = [System.Convert]::FromBase64String($certB64)
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certBytes)
    try {
        $sanExt = $cert.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.17" } | Select-Object -First 1
        if ($null -eq $sanExt) {
            Fail "Sigstore signing certificate is missing SAN extension"
        }
        $sanText = $sanExt.Format($false)
        $uriMatch = [regex]::Match($sanText, '(?:URL|URI)\s*=\s*([^\s,]+)')
        if (-not $uriMatch.Success) {
            Fail "Sigstore signing certificate is missing SAN URI identity"
        }
        $certIdentity = $uriMatch.Groups[1].Value
        if ($certIdentity -notmatch $Policy.certificate_identity_regexp) {
            Fail "Sigstore certificate identity '$certIdentity' does not match trusted workflow pattern"
        }

        $extMap = @{}
        foreach ($ext in $cert.Extensions) {
            $extMap[$ext.Oid.Value] = $ext.RawData
        }

        $certIssuer = $null
        if ($extMap.ContainsKey("1.3.6.1.4.1.57264.1.8")) {
            $certIssuer = Decode-Asn1Utf8String $extMap["1.3.6.1.4.1.57264.1.8"] $false
        } elseif ($extMap.ContainsKey("1.3.6.1.4.1.57264.1.1")) {
            $certIssuer = Decode-Asn1Utf8String $extMap["1.3.6.1.4.1.57264.1.1"] $true
        }
        if ($certIssuer -ne $Policy.oidc_issuer) {
            Fail "Sigstore certificate issuer '$certIssuer' does not match trusted issuer '$($Policy.oidc_issuer)'"
        }

        $expectedRepoUri = "https://$($Policy.github_host)/$($Policy.repository)"
        $certRepo = if ($extMap.ContainsKey("1.3.6.1.4.1.57264.1.12")) { Decode-Asn1Utf8String $extMap["1.3.6.1.4.1.57264.1.12"] $false } else { $null }
        if ($certRepo -ne $expectedRepoUri) {
            Fail "Sigstore certificate repository '$certRepo' does not match '$expectedRepoUri'"
        }

        $certCommit = if ($extMap.ContainsKey("1.3.6.1.4.1.57264.1.13")) { Decode-Asn1Utf8String $extMap["1.3.6.1.4.1.57264.1.13"] $false } else { $null }
        if ($certCommit -ne $ExpectedCommit) {
            Fail "Sigstore certificate commit '$certCommit' does not match expected commit '$ExpectedCommit'"
        }

        if ($extMap.ContainsKey("1.3.6.1.4.1.57264.1.9")) {
            $signerUri = Decode-Asn1Utf8String $extMap["1.3.6.1.4.1.57264.1.9"] $false
            if ($signerUri -and ($signerUri -notmatch $Policy.certificate_identity_regexp)) {
                Fail "Sigstore certificate buildSignerURI '$signerUri' does not match trusted workflow pattern"
            }
        }
        if ($extMap.ContainsKey("1.3.6.1.4.1.57264.1.11")) {
            $runnerEnv = Decode-Asn1Utf8String $extMap["1.3.6.1.4.1.57264.1.11"] $false
            if ($runnerEnv -and ($runnerEnv -ne "github-hosted")) {
                Fail "Sigstore certificate runnerEnvironment '$runnerEnv' is not github-hosted"
            }
        }

        return $certIdentity
    } finally {
        $cert.Dispose()
    }
}

function Parse-And-ValidateChecksums([string]$ChecksumsFile, [string]$NormalizedVersion) {
    $raw = Get-Content -Path $ChecksumsFile -Raw
    if ([string]::IsNullOrEmpty($raw)) {
        Fail "checksums manifest is empty"
    }
    $normalized = $raw.Replace("`r`n", "`n")
    if ($normalized.EndsWith("`n")) {
        $normalized = $normalized.Substring(0, $normalized.Length - 1)
    }
    if ([string]::IsNullOrEmpty($normalized)) {
        Fail "checksums manifest contains no entries"
    }

    $entries = @{}
    $lines = $normalized.Split("`n")
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        $lineNum = $i + 1
        if ($line -notmatch '^([0-9a-f]{64})  ([^/\\\s]+)$') {
            Fail "checksums manifest line $lineNum is malformed"
        }
        $digest = $Matches[1]
        $subject = $Matches[2]
        if ($subject -eq "." -or $subject -eq ".." -or $subject.Contains("..")) {
            Fail "checksums manifest line $lineNum contains unsafe subject '$subject'"
        }
        if ($entries.ContainsKey($subject)) {
            Fail "checksums manifest contains duplicate subject '$subject'"
        }
        $entries[$subject] = $digest
    }

    $expected = [System.Collections.Generic.HashSet[string]]::new()
    $platforms = @(
        @{ os = "darwin";  arch = "amd64"; fmt = "tar.gz"; ext = "" },
        @{ os = "darwin";  arch = "arm64"; fmt = "tar.gz"; ext = "" },
        @{ os = "linux";   arch = "amd64"; fmt = "tar.gz"; ext = "" },
        @{ os = "linux";   arch = "arm64"; fmt = "tar.gz"; ext = "" },
        @{ os = "windows"; arch = "amd64"; fmt = "zip";    ext = ".exe" },
        @{ os = "windows"; arch = "arm64"; fmt = "zip";    ext = ".exe" }
    )
    foreach ($p in $platforms) {
        [void]$expected.Add("$($Policy.project_name)_${NormalizedVersion}_$($p.os)_$($p.arch).$($p.fmt)")
        [void]$expected.Add("$($Policy.project_name)_${NormalizedVersion}_$($p.os)_$($p.arch)$($Policy.sbom_extension)")
        [void]$expected.Add("$($Policy.project_name)_${NormalizedVersion}_$($p.os)_$($p.arch)$($p.ext)")
    }

    if ($entries.Count -ne $expected.Count) {
        Fail "checksums manifest entry count $($entries.Count) does not match expected $($expected.Count)"
    }
    foreach ($subject in $expected) {
        if (-not $entries.ContainsKey($subject)) {
            Fail "checksums manifest is missing expected subject '$subject'"
        }
    }
    return $entries
}

function Validate-SbomJson([string]$SbomFile, [string]$ExpectedSubject, [string]$NormalizedVersion, [string]$ExpectedBinarySha) {
    $sbom = Get-Content -Path $SbomFile -Raw | ConvertFrom-Json
    if ($sbom.spdxVersion -ne "SPDX-2.3" -or $sbom.dataLicense -ne "CC0-1.0" -or $sbom.SPDXID -ne "SPDXRef-DOCUMENT") {
        Fail "SBOM '$SbomFile' is not a valid SPDX-2.3 document"
    }
    $pkg = $sbom.packages | Where-Object { $_.SPDXID -eq "SPDXRef-Binary" } | Select-Object -First 1
    if ($null -eq $pkg) {
        Fail "SBOM '$SbomFile' is missing SPDXRef-Binary package"
    }
    if ($pkg.name -ne $ExpectedSubject -or $pkg.versionInfo -ne $NormalizedVersion) {
        Fail "SBOM '$SbomFile' package metadata does not match $ExpectedSubject@$NormalizedVersion"
    }
    $matchedDigest = $pkg.checksums | Where-Object { $_.algorithm.ToUpperInvariant() -eq "SHA256" -and $_.checksumValue -eq $ExpectedBinarySha } | Select-Object -First 1
    if ($null -eq $matchedDigest) {
        Fail "SBOM '$SbomFile' does not contain expected binary SHA-256 '$ExpectedBinarySha'"
    }
}

function Verify-GhAttestation([string]$ArtifactPath, [string]$ExpectedDigest, [string]$ExpectedCommit, [string]$BundleFile) {
    $args = @(
        "attestation", "verify", $ArtifactPath,
        "--repo", $Policy.repository,
        "--signer-workflow", $Policy.release_workflow,
        "--cert-oidc-issuer", $Policy.oidc_issuer,
        "--source-digest", $ExpectedCommit,
        "--predicate-type", $Policy.attestation_predicate_type,
        "--deny-self-hosted-runners",
        "--format", "json"
    )
    if (-not [string]::IsNullOrWhiteSpace($BundleFile)) {
        $args += @("--bundle", $BundleFile)
    }

    $rawJson = & gh @args
    if ($LASTEXITCODE -ne 0) {
        Fail "gh attestation verify failed for $(Split-Path -Leaf $ArtifactPath)"
    }
    $results = ($rawJson -join "`n") | ConvertFrom-Json
    if ($null -eq $results -or $results.Count -eq 0) {
        Fail "gh attestation verify returned zero verified attestations"
    }

    $expectedRepoUri = "https://$($Policy.github_host)/$($Policy.repository)"
    $matched = $false
    foreach ($entry in $results) {
        $cert = $entry.verificationResult.signature.certificate
        $stmt = $entry.verificationResult.statement
        $signerId = if ($cert.buildSignerURI) { $cert.buildSignerURI } else { $cert.subjectAlternativeName }
        $runnerEnv = if ($cert.runnerEnvironment) { $cert.runnerEnvironment } else { "github-hosted" }

        if ($cert.issuer -ne $Policy.oidc_issuer) { continue }
        if ($cert.sourceRepositoryURI -ne $expectedRepoUri) { continue }
        if ($cert.sourceRepositoryDigest -ne $ExpectedCommit) { continue }
        if ($signerId -notmatch $Policy.certificate_identity_regexp) { continue }
        if ($runnerEnv -ne "github-hosted") { continue }
        if ($stmt.predicateType -ne $Policy.attestation_predicate_type) { continue }

        foreach ($subj in $stmt.subject) {
            if ($subj.digest.sha256 -and ($subj.digest.sha256.ToLowerInvariant() -eq $ExpectedDigest)) {
                $matched = $true
                break
            }
        }
        if ($matched) { break }
    }
    if (-not $matched) {
        Fail "gh attestation verify policy check failed for $(Split-Path -Leaf $ArtifactPath)"
    }
}

function Extract-SafeZipBinary([string]$ArchiveFile, [string]$BinaryName, [string]$DestinationFile) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchiveFile)
    try {
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        $targetEntry = $null
        $totalBytes = [int64]0
        $maxFileBytes = [int64](256 * 1024 * 1024)
        $maxTotalBytes = [int64](512 * 1024 * 1024)

        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName
            if ([string]::IsNullOrEmpty($name) -or $name.StartsWith("/") -or $name.StartsWith("\") -or $name.Contains("/") -or $name.Contains("\") -or $name.Contains(":") -or $name -eq "." -or $name -eq ".." -or $name.Contains("..")) {
                Fail "unsafe zip entry path '$name'"
            }
            # Reject Unix symlink mode (0120000) or directory attribute (0x10) or reparse point (0x400).
            $unixMode = ($entry.ExternalAttributes -shr 16) -band 0xF000
            if ($unixMode -eq 0xA000 -or $unixMode -eq 0x4000) {
                Fail "unsafe non-regular zip entry '$name'"
            }
            $dosAttr = $entry.ExternalAttributes -band 0xFFFF
            if (($dosAttr -band 0x10) -ne 0 -or ($dosAttr -band 0x400) -ne 0) {
                Fail "unsafe directory or reparse-point zip entry '$name'"
            }
            if (-not $seen.Add($name)) {
                Fail "duplicate zip entry '$name'"
            }
            if ($entry.Length -lt 0 -or $entry.Length -gt $maxFileBytes) {
                Fail "zip entry '$name' exceeds allowed size"
            }
            $totalBytes += $entry.Length
            if ($totalBytes -gt $maxTotalBytes) {
                Fail "zip archive total uncompressed size exceeds allowed limit"
            }
            if ($name -eq $BinaryName) {
                $targetEntry = $entry
            }
        }
        if ($null -eq $targetEntry) {
            Fail "zip archive does not contain expected binary '$BinaryName'"
        }

        $inStream = $targetEntry.Open()
        try {
            $outStream = [System.IO.File]::Open($DestinationFile, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $inStream.CopyTo($outStream)
            } finally {
                $outStream.Dispose()
            }
        } finally {
            $inStream.Dispose()
        }
    } finally {
        $zip.Dispose()
    }
}

if (-not [string]::IsNullOrWhiteSpace($PolicyPath)) {
    if (-not (Test-Path -LiteralPath $PolicyPath -PathType Leaf)) {
        Fail "policy file not found: $PolicyPath"
    }
    $policyItem = Get-Item -LiteralPath $PolicyPath
    if (($policyItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Fail "policy file must not be a symlink: $PolicyPath"
    }
    $loaded = Get-Content -LiteralPath $PolicyPath -Raw | ConvertFrom-Json
    $Policy.schema_version = [int]$loaded.schema_version
    $Policy.receipt_schema_version = [int]$loaded.receipt_schema_version
    $Policy.project_name = [string]$loaded.project_name
    $Policy.repository = [string]$loaded.repository
    $Policy.github_host = [string]$loaded.github_host
    $Policy.oidc_issuer = [string]$loaded.oidc_issuer
    $Policy.release_workflow = [string]$loaded.release_workflow
    $Policy.certificate_identity_regexp = [string]$loaded.certificate_identity_regexp
    $Policy.attestation_predicate_type = [string]$loaded.attestation_predicate_type
    $Policy.checksums_filename = [string]$loaded.checksums_filename
    $Policy.checksums_bundle_filename = [string]$loaded.checksums_bundle_filename
    $Policy.sbom_extension = [string]$loaded.sbom_extension
    if ($Policy.schema_version -ne 1 -or $Policy.receipt_schema_version -ne 1) {
        Fail "unsupported policy or receipt schema version"
    }
}

if (-not [string]::IsNullOrWhiteSpace($Platform)) {
    $parts = $Platform.Split("/")
    if ($parts.Length -ne 2) {
        Fail "invalid -Platform '$Platform' (expected <os>/<arch>)"
    }
    $OS = $parts[0]
    $Arch = $parts[1]
}
if ([string]::IsNullOrWhiteSpace($OS) -or [string]::IsNullOrWhiteSpace($Arch)) {
    Fail "explicit -OS and -Arch (or -Platform <os>/<arch>) are required"
}

$NormalizedVersion = $Version.Trim()
if ($NormalizedVersion.StartsWith("server/")) { $NormalizedVersion = $NormalizedVersion.Substring(7) }
if ($NormalizedVersion.StartsWith("v")) { $NormalizedVersion = $NormalizedVersion.Substring(1) }
if ($NormalizedVersion -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$') {
    Fail "invalid semantic version '$Version'"
}
$Tag = "v$NormalizedVersion"
$ServerTag = "server/v$NormalizedVersion"

if ($Commit -notmatch '^[0-9a-f]{40}$') {
    Fail "invalid -Commit '$Commit' (expected 40 lowercase hex characters)"
}

$PlatformKey = "$OS/$Arch"
if ($PlatformKey -notin @("windows/amd64", "windows/arm64")) {
    Fail "Windows installer supports windows/amd64 and windows/arm64 (got '$PlatformKey')"
}
$ArchiveFormat = "zip"
$BinaryName = "$($Policy.project_name).exe"
$ArchiveName = "$($Policy.project_name)_${NormalizedVersion}_${OS}_${Arch}.${ArchiveFormat}"
$SbomName = "$($Policy.project_name)_${NormalizedVersion}_${OS}_${Arch}$($Policy.sbom_extension)"
$RawBinarySubject = "$($Policy.project_name)_${NormalizedVersion}_${OS}_${Arch}.exe"

Require-Command "cosign"
Require-Command "gh"

if ([string]::IsNullOrWhiteSpace($ReceiptPath)) {
    $baseConfig = if (-not [string]::IsNullOrWhiteSpace($env:XDG_CONFIG_HOME)) { $env:XDG_CONFIG_HOME } else { Join-Path $env:USERPROFILE ".config" }
    $ReceiptPath = Join-Path (Join-Path $baseConfig "boveda") "verification-receipt.json"
}

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("boveda-verify-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
try {
    $DownloadDir = Join-Path $WorkDir "assets"
    New-Item -ItemType Directory -Path $DownloadDir -Force | Out-Null

    $RequiredFiles = @($Policy.checksums_filename, $Policy.checksums_bundle_filename, $ArchiveName, $SbomName)
    if (-not [string]::IsNullOrWhiteSpace($AssetDir)) {
        foreach ($name in $RequiredFiles) {
            $src = Join-Path $AssetDir $name
            if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
                Fail "missing required verification asset '$name' in '$AssetDir'"
            }
            Copy-Item -LiteralPath $src -Destination (Join-Path $DownloadDir $name) -Force
        }
    } else {
        $BaseUrl = "https://$($Policy.github_host)/$($Policy.repository)/releases/download/$Tag"
        foreach ($name in $RequiredFiles) {
            Invoke-WebRequest -Uri "$BaseUrl/$name" -OutFile (Join-Path $DownloadDir $name) -UseBasicParsing
        }
    }

    $ChecksumsPath = Join-Path $DownloadDir $Policy.checksums_filename
    $BundlePath = Join-Path $DownloadDir $Policy.checksums_bundle_filename
    $ArchivePath = Join-Path $DownloadDir $ArchiveName
    $SbomPath = Join-Path $DownloadDir $SbomName

    # Step 1: Verify checksums.txt signature via cosign + Fulcio X.509 certificate claims.
    & cosign verify-blob `
        --bundle $BundlePath `
        --certificate-oidc-issuer $Policy.oidc_issuer `
        --certificate-identity-regexp $Policy.certificate_identity_regexp `
        $ChecksumsPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Fail "cosign verify-blob failed for $($Policy.checksums_filename)"
    }
    $CertIdentity = Verify-SigstoreBundleCertificate $BundlePath $Commit

    # Step 2: Strictly parse and validate all 18 expected subjects in checksums.txt.
    $Entries = Parse-And-ValidateChecksums $ChecksumsPath $NormalizedVersion
    $ChecksumsSha256 = Get-LowerSHA256 $ChecksumsPath

    # Step 3: Verify archive and SBOM digests and SPDX content.
    $ActualArchiveSha = Get-LowerSHA256 $ArchivePath
    if ($ActualArchiveSha -ne $Entries[$ArchiveName]) {
        Fail "archive '$ArchiveName' digest mismatch (got $ActualArchiveSha, expected $($Entries[$ArchiveName]))"
    }
    $ActualSbomSha = Get-LowerSHA256 $SbomPath
    if ($ActualSbomSha -ne $Entries[$SbomName]) {
        Fail "SBOM '$SbomName' digest mismatch (got $ActualSbomSha, expected $($Entries[$SbomName]))"
    }
    Validate-SbomJson $SbomPath $RawBinarySubject $NormalizedVersion $Entries[$RawBinarySubject]

    # Step 4: Verify archive GitHub provenance attestation.
    Verify-GhAttestation $ArchivePath $ActualArchiveSha $Commit $ArchiveBundle

    # Step 5: Inspect ZIP safety and extract only boveda.exe.
    $ExtractDir = Join-Path $WorkDir "extract"
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    $ExtractedBinary = Join-Path $ExtractDir $BinaryName
    Extract-SafeZipBinary $ArchivePath $BinaryName $ExtractedBinary

    # Step 6: Verify extracted binary digest against checksums.txt.
    $ActualBinarySha = Get-LowerSHA256 $ExtractedBinary
    if ($ActualBinarySha -ne $Entries[$RawBinarySubject]) {
        Fail "extracted binary '$BinaryName' digest mismatch (got $ActualBinarySha, expected $($Entries[$RawBinarySubject]))"
    }

    # Step 7: Verify extracted binary GitHub provenance attestation.
    Verify-GhAttestation $ExtractedBinary $ActualBinarySha $Commit $BinaryBundle

    # Step 8: Atomic install (only after all verification passes).
    $InstalledPath = ""
    if (-not $VerifyOnly) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        $FinalPath = Join-Path $InstallDir $BinaryName
        $StagedPath = Join-Path $InstallDir (".$BinaryName.install." + [System.Guid]::NewGuid().ToString("N") + ".tmp")
        Copy-Item -LiteralPath $ExtractedBinary -Destination $StagedPath -Force
        try {
            if ((Get-LowerSHA256 $StagedPath) -ne $ActualBinarySha) {
                Fail "staged binary digest changed before atomic replacement"
            }
            if (Test-Path -LiteralPath $FinalPath) {
                [System.IO.File]::Replace($StagedPath, $FinalPath, $null, $true)
            } else {
                Move-Item -LiteralPath $StagedPath -Destination $FinalPath -Force
            }
            $InstalledPath = $FinalPath
        } catch {
            if (Test-Path -LiteralPath $StagedPath) {
                Remove-Item -LiteralPath $StagedPath -Force -ErrorAction SilentlyContinue
            }
            throw
        }
    }

    # Step 9: Emit versioned verification receipt (cached evidence only).
    if (Test-Path -LiteralPath $ReceiptPath) {
        $existingReceipt = Get-Item -LiteralPath $ReceiptPath
        if (($existingReceipt.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Fail "refusing to write receipt through symlink '$ReceiptPath'"
        }
    }
    $ReceiptDir = Split-Path -Parent $ReceiptPath
    New-Item -ItemType Directory -Path $ReceiptDir -Force | Out-Null

    $ReceiptObj = [ordered]@{
        schema_version        = $Policy.receipt_schema_version
        evidence_kind         = "cached_verification_receipt"
        policy_schema_version = $Policy.schema_version
        tool                  = $ToolName
        binary_name           = $BinaryName
        binary_sha256         = $ActualBinarySha
        archive_name          = $ArchiveName
        archive_sha256        = $ActualArchiveSha
        sbom_name             = $SbomName
        sbom_sha256           = $ActualSbomSha
        checksums_sha256      = $ChecksumsSha256
        os                    = $OS
        arch                  = $Arch
        repository            = $Policy.repository
        workflow              = $Policy.release_workflow
        oidc_issuer           = $Policy.oidc_issuer
        certificate_identity  = $CertIdentity
        tag                   = $Tag
        server_tag            = $ServerTag
        version               = $NormalizedVersion
        commit                = $Commit
        verified_at           = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    if (-not [string]::IsNullOrWhiteSpace($InstalledPath)) {
        $ReceiptObj["binary_path"] = $InstalledPath
    }

    $ReceiptTmp = Join-Path $ReceiptDir (".verification-receipt." + [System.Guid]::NewGuid().ToString("N") + ".tmp")
    ($ReceiptObj | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $ReceiptTmp -Encoding UTF8
    if (Test-Path -LiteralPath $ReceiptPath) {
        [System.IO.File]::Replace($ReceiptTmp, $ReceiptPath, $null, $true)
    } else {
        Move-Item -LiteralPath $ReceiptTmp -Destination $ReceiptPath -Force
    }

    if ($VerifyOnly) {
        Write-Output "Verified $Tag ($OS/$Arch, commit $Commit, sha256 $ActualBinarySha). Receipt written to $ReceiptPath"
    } else {
        Write-Output "Verified and installed $Tag ($OS/$Arch, commit $Commit, sha256 $ActualBinarySha) to $InstalledPath. Receipt written to $ReceiptPath"
    }
} finally {
    if (Test-Path -LiteralPath $WorkDir) {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

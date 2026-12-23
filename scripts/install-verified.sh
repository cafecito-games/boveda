#!/usr/bin/env bash
# Copyright (c) 2026 Cafecito Games LLC
# SPDX-License-Identifier: MIT
#
# Verified local installer and offline/online verifier for Boveda CLI releases.
# Requires explicit version, platform (os/arch), and git commit SHA, and uses
# independently installed `cosign` and `gh` binaries. Fails closed on any
# missing tool, signature mismatch, attestation mismatch, manifest anomaly,
# unsafe archive entry, or digest mismatch without modifying any existing install.

set -euo pipefail

INSTALLER_VERSION="1"
TOOL_NAME="boveda-install-verified-sh/v${INSTALLER_VERSION}"

# Pinned default verifier policy (kept in lockstep with server/internal/releaseverify/policy.json).
POLICY_SCHEMA_VERSION=1
RECEIPT_SCHEMA_VERSION=1
PROJECT_NAME="boveda"
TRUSTED_REPO="cafecito-games/boveda"
TRUSTED_GITHUB_HOST="github.com"
TRUSTED_OIDC_ISSUER="https://token.actions.githubusercontent.com"
TRUSTED_WORKFLOW="cafecito-games/boveda/.github/workflows/release.yml"
TRUSTED_CERT_IDENTITY_REGEXP='^https://github\.com/cafecito-games/boveda/\.github/workflows/release\.yml@refs/(heads/main|tags/server/v.+)$'
TRUSTED_PREDICATE_TYPE="https://slsa.dev/provenance/v1"
CHECKSUMS_FILENAME="checksums.txt"
CHECKSUMS_BUNDLE_FILENAME="checksums.txt.sigstore.json"
SBOM_EXTENSION=".spdx.json"

usage() {
	cat <<'EOF' >&2
Usage:
  install-verified.sh --version <version> --os <os> --arch <arch> --commit <40-hex-sha> [options]

Required flags:
  --version <ver>           Release version or tag (e.g. 0.5.0, v0.5.0, server/v0.5.0, 0.5.0-rc.1)
  --os <os>                 Target OS: darwin, linux, or windows (or use --platform <os>/<arch>)
  --arch <arch>             Target arch: amd64 or arm64 (or use --platform <os>/<arch>)
  --commit <sha>            Expected 40-character lowercase git commit SHA for the release

Optional flags:
  --platform <os>/<arch>    Combined platform specifier (alternative to --os and --arch)
  --install-dir <dir>       Destination directory for atomic install (default: /usr/local/bin)
  --verify-only             Verify archive, SBOM, signature, and attestations without installing
  --receipt-path <path>     Path for versioned verification receipt JSON
                            (default: ${XDG_CONFIG_HOME:-$HOME/.config}/boveda/verification-receipt.json)
  --asset-dir <dir>         Verify pre-downloaded assets from a local directory instead of downloading
  --archive-bundle <path>   Optional offline GitHub attestation bundle for the archive
  --binary-bundle <path>    Optional offline GitHub attestation bundle for the raw binary
  --policy <path>           Optional local verifier policy JSON file (never loaded from downloads)
  -h, --help                Show this help text
EOF
}

die() {
	printf 'install-verified: ERROR: %s\n' "$*" >&2
	exit 1
}

require_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "required dependency '$1' is not installed on PATH (no unsigned fallback)"
}

sha256_file() {
	local file="$1"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$file" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$file" | awk '{print $1}'
	else
		die "neither sha256sum nor shasum is installed"
	fi
}

load_local_policy() {
	local policy_file="$1"
	[[ -e "$policy_file" ]] || die "policy file not found: $policy_file"
	[[ ! -L "$policy_file" ]] || die "policy file must not be a symlink: $policy_file"
	[[ -f "$policy_file" ]] || die "policy file must be a regular file: $policy_file"

	POLICY_SCHEMA_VERSION="$(jq -er '.schema_version' "$policy_file")" || die "invalid policy schema_version"
	RECEIPT_SCHEMA_VERSION="$(jq -er '.receipt_schema_version' "$policy_file")" || die "invalid policy receipt_schema_version"
	PROJECT_NAME="$(jq -er '.project_name' "$policy_file")" || die "invalid policy project_name"
	TRUSTED_REPO="$(jq -er '.repository' "$policy_file")" || die "invalid policy repository"
	TRUSTED_GITHUB_HOST="$(jq -er '.github_host' "$policy_file")" || die "invalid policy github_host"
	TRUSTED_OIDC_ISSUER="$(jq -er '.oidc_issuer' "$policy_file")" || die "invalid policy oidc_issuer"
	TRUSTED_WORKFLOW="$(jq -er '.release_workflow' "$policy_file")" || die "invalid policy release_workflow"
	TRUSTED_CERT_IDENTITY_REGEXP="$(jq -er '.certificate_identity_regexp' "$policy_file")" || die "invalid policy certificate_identity_regexp"
	TRUSTED_PREDICATE_TYPE="$(jq -er '.attestation_predicate_type' "$policy_file")" || die "invalid policy attestation_predicate_type"
	CHECKSUMS_FILENAME="$(jq -er '.checksums_filename' "$policy_file")" || die "invalid policy checksums_filename"
	CHECKSUMS_BUNDLE_FILENAME="$(jq -er '.checksums_bundle_filename' "$policy_file")" || die "invalid policy checksums_bundle_filename"
	SBOM_EXTENSION="$(jq -er '.sbom_extension' "$policy_file")" || die "invalid policy sbom_extension"

	[[ "$POLICY_SCHEMA_VERSION" == "1" ]] || die "unsupported policy schema_version: $POLICY_SCHEMA_VERSION"
	[[ "$RECEIPT_SCHEMA_VERSION" == "1" ]] || die "unsupported receipt_schema_version: $RECEIPT_SCHEMA_VERSION"
	[[ "$TRUSTED_OIDC_ISSUER" == https://* ]] || die "policy oidc_issuer must use https://"
	[[ "$TRUSTED_WORKFLOW" == "${TRUSTED_REPO}/.github/workflows/"* ]] || die "policy release_workflow must belong to ${TRUSTED_REPO}/.github/workflows/"
}

extract_fulcio_ext_string() {
	local cert_der="$1"
	local target_oid="$2"
	local allow_raw="${3:-0}"

	local asn1_out
	asn1_out="$(openssl asn1parse -inform DER -in "$cert_der" 2>/dev/null)" || return 1

	local next_offset
	next_offset="$(printf '%s\n' "$asn1_out" | awk -v oid=":${target_oid}" '
		found {
			split($1, parts, ":")
			print parts[1]
			exit
		}
		index($0, oid) > 0 && substr($0, length($0) - length(oid) + 1) == oid {
			found = 1
		}
	')"
	[[ -n "$next_offset" ]] || return 1

	local decoded
	decoded="$(openssl asn1parse -inform DER -in "$cert_der" -strparse "$next_offset" 2>/dev/null | sed -n 's/.*prim:[[:space:]]*UTF8STRING[[:space:]]*://p; s/.*prim:[[:space:]]*IA5STRING[[:space:]]*://p' | head -n 1)"
	if [[ -n "$decoded" ]]; then
		printf '%s' "$decoded"
		return 0
	fi
	if [[ "$allow_raw" == "1" ]]; then
		# Legacy Fulcio OID 1.3.6.1.4.1.57264.1.1 stores raw UTF-8 inside the OCTET STRING.
		local hex_val
		hex_val="$(printf '%s\n' "$asn1_out" | awk -v off="${next_offset}:" 'index($1, off) == 1 { sub(/.*\[HEX DUMP\]:/, ""); print; exit }')"
		if [[ -n "$hex_val" ]]; then
			printf '%s' "$hex_val" | xxd -r -p 2>/dev/null || return 1
			return 0
		fi
	fi
	return 1
}

verify_sigstore_bundle_cert() {
	local bundle_path="$1"
	local expected_commit="$2"
	local work_dir="$3"
	local expected_repo_uri="https://${TRUSTED_GITHUB_HOST}/${TRUSTED_REPO}"

	local cert_b64
	cert_b64="$(jq -er '
		.verificationMaterial.certificate.rawBytes //
		.verificationMaterial.x509CertificateChain.certificates[0].rawBytes //
		empty
	' "$bundle_path")" || die "Sigstore bundle is missing embedded X.509 signing certificate"

	local cert_der="${work_dir}/signing-cert.der"
	printf '%s' "$cert_b64" | base64 --decode > "$cert_der" 2>/dev/null \
		|| printf '%s' "$cert_b64" | base64 -D > "$cert_der" 2>/dev/null \
		|| die "failed to decode signing certificate from Sigstore bundle"

	local san_uri
	san_uri="$(openssl x509 -inform DER -in "$cert_der" -noout -text 2>/dev/null | sed -n 's/.*URI:\([^,[:space:]]*\).*/\1/p' | head -n 1)"
	[[ -n "$san_uri" ]] || die "Sigstore signing certificate is missing SAN URI identity"
	[[ "$san_uri" =~ $TRUSTED_CERT_IDENTITY_REGEXP ]] || die "Sigstore certificate identity '${san_uri}' does not match trusted workflow pattern"

	local cert_issuer
	cert_issuer="$(extract_fulcio_ext_string "$cert_der" "1.3.6.1.4.1.57264.1.8" 0 || extract_fulcio_ext_string "$cert_der" "1.3.6.1.4.1.57264.1.1" 1 || true)"
	[[ "$cert_issuer" == "$TRUSTED_OIDC_ISSUER" ]] || die "Sigstore certificate issuer '${cert_issuer}' does not match trusted issuer '${TRUSTED_OIDC_ISSUER}'"

	local cert_repo
	cert_repo="$(extract_fulcio_ext_string "$cert_der" "1.3.6.1.4.1.57264.1.12" 0 || true)"
	[[ "$cert_repo" == "$expected_repo_uri" ]] || die "Sigstore certificate repository '${cert_repo}' does not match '${expected_repo_uri}'"

	local cert_commit
	cert_commit="$(extract_fulcio_ext_string "$cert_der" "1.3.6.1.4.1.57264.1.13" 0 || true)"
	[[ "$cert_commit" == "$expected_commit" ]] || die "Sigstore certificate commit '${cert_commit}' does not match expected commit '${expected_commit}'"

	local cert_signer_uri
	cert_signer_uri="$(extract_fulcio_ext_string "$cert_der" "1.3.6.1.4.1.57264.1.9" 0 || true)"
	if [[ -n "$cert_signer_uri" ]]; then
		[[ "$cert_signer_uri" =~ $TRUSTED_CERT_IDENTITY_REGEXP ]] || die "Sigstore certificate buildSignerURI '${cert_signer_uri}' does not match trusted workflow pattern"
	fi

	local cert_runner_env
	cert_runner_env="$(extract_fulcio_ext_string "$cert_der" "1.3.6.1.4.1.57264.1.11" 0 || true)"
	if [[ -n "$cert_runner_env" && "$cert_runner_env" != "github-hosted" ]]; then
		die "Sigstore certificate runnerEnvironment '${cert_runner_env}' is not github-hosted"
	fi

	VERIFIED_CERT_IDENTITY="$san_uri"
}

validate_and_parse_checksums() {
	local checksums_file="$1"
	local version="$2"
	local work_dir="$3"

	[[ -s "$checksums_file" ]] || die "checksums manifest is empty"

	local expected_list="${work_dir}/expected-subjects.txt"
	local actual_list="${work_dir}/actual-subjects.txt"
	: > "$expected_list"
	: > "$actual_list"

	local plat_os plat_arch plat_fmt plat_ext
	for spec in \
		"darwin:amd64:tar.gz:" \
		"darwin:arm64:tar.gz:" \
		"linux:amd64:tar.gz:" \
		"linux:arm64:tar.gz:" \
		"windows:amd64:zip:.exe" \
		"windows:arm64:zip:.exe"; do
		IFS=':' read -r plat_os plat_arch plat_fmt plat_ext <<< "$spec"
		{
			printf '%s_%s_%s_%s.%s\n' "$PROJECT_NAME" "$version" "$plat_os" "$plat_arch" "$plat_fmt"
			printf '%s_%s_%s_%s%s\n' "$PROJECT_NAME" "$version" "$plat_os" "$plat_arch" "$SBOM_EXTENSION"
			printf '%s_%s_%s_%s%s\n' "$PROJECT_NAME" "$version" "$plat_os" "$plat_arch" "$plat_ext"
		} >> "$expected_list"
	done
	LC_ALL=C sort "$expected_list" -o "$expected_list"

	local line_no=0
	local line subject
	while IFS= read -r line || [[ -n "$line" ]]; do
		line_no=$((line_no + 1))
		line="${line%$'\r'}"
		[[ -n "$line" ]] || die "checksums manifest line ${line_no} is blank"
		[[ "$line" =~ ^([0-9a-f]{64})\ \ ([^/\\[:space:]]+)$ ]] || die "checksums manifest line ${line_no} is malformed"
		subject="${BASH_REMATCH[2]}"
		[[ "$subject" != "." && "$subject" != ".." && "$subject" != *".."* ]] || die "checksums manifest line ${line_no} has unsafe subject '${subject}'"
		printf '%s\n' "$subject" >> "$actual_list"
	done < "$checksums_file"

	local duplicate_subject
	duplicate_subject="$(LC_ALL=C sort "$actual_list" | uniq -d | head -n 1)"
	[[ -z "$duplicate_subject" ]] || die "checksums manifest contains duplicate subject '${duplicate_subject}'"

	LC_ALL=C sort "$actual_list" -o "$actual_list"
	if ! diff -u "$expected_list" "$actual_list" >/dev/null 2>&1; then
		die "checksums manifest subjects do not match expected release subjects for version ${version}"
	fi
}

lookup_checksum() {
	local checksums_file="$1"
	local subject="$2"
	awk -v target="$subject" '
		{
			sub(/\r$/, "")
			if (substr($0, 67) == target) {
				print substr($0, 1, 64)
				count++
			}
		}
		END {
			if (count != 1) {
				exit 1
			}
		}
	' "$checksums_file"
}

validate_sbom_json() {
	local sbom_file="$1"
	local expected_subject="$2"
	local expected_version="$3"
	local expected_binary_sha="$4"

	jq -e \
		--arg subject "$expected_subject" \
		--arg version "$expected_version" \
		--arg digest "$expected_binary_sha" \
		'
		.spdxVersion == "SPDX-2.3"
		and .dataLicense == "CC0-1.0"
		and .SPDXID == "SPDXRef-DOCUMENT"
		and any(.packages[]?;
			.SPDXID == "SPDXRef-Binary"
			and .name == $subject
			and .versionInfo == $version
			and any(.checksums[]?; (.algorithm | ascii_upcase) == "SHA256" and .checksumValue == $digest)
		)
		' "$sbom_file" >/dev/null || die "SBOM '${sbom_file}' failed SPDX-2.3 and binary digest validation"
}

verify_gh_attestation() {
	local artifact_path="$1"
	local expected_digest="$2"
	local expected_commit="$3"
	local bundle_path="$4"
	local expected_repo_uri="https://${TRUSTED_GITHUB_HOST}/${TRUSTED_REPO}"

	local args=(
		attestation verify "$artifact_path"
		--repo "$TRUSTED_REPO"
		--signer-workflow "$TRUSTED_WORKFLOW"
		--cert-oidc-issuer "$TRUSTED_OIDC_ISSUER"
		--source-digest "$expected_commit"
		--predicate-type "$TRUSTED_PREDICATE_TYPE"
		--deny-self-hosted-runners
		--format json
	)
	if [[ -n "$bundle_path" ]]; then
		args+=(--bundle "$bundle_path")
	fi

	local output
	output="$(gh "${args[@]}")" || die "gh attestation verify failed for $(basename "$artifact_path")"

	jq -e \
		--arg issuer "$TRUSTED_OIDC_ISSUER" \
		--arg repo_uri "$expected_repo_uri" \
		--arg commit "$expected_commit" \
		--arg identity_re "$TRUSTED_CERT_IDENTITY_REGEXP" \
		--arg predicate "$TRUSTED_PREDICATE_TYPE" \
		--arg digest "$expected_digest" \
		'
		(type == "array" and length > 0)
		and any(.[];
			.verificationResult.signature.certificate.issuer == $issuer
			and .verificationResult.signature.certificate.sourceRepositoryURI == $repo_uri
			and .verificationResult.signature.certificate.sourceRepositoryDigest == $commit
			and (((.verificationResult.signature.certificate.buildSignerURI // .verificationResult.signature.certificate.subjectAlternativeName // "") | test($identity_re)))
			and ((.verificationResult.signature.certificate.runnerEnvironment // "github-hosted") == "github-hosted")
			and .verificationResult.statement.predicateType == $predicate
			and any(.verificationResult.statement.subject[]?; ((.digest.sha256 // "") | ascii_downcase) == $digest)
		)
		' <<< "$output" >/dev/null || die "gh attestation verify policy check failed for $(basename "$artifact_path")"
}

safe_extract_tar_gz() {
	local archive_path="$1"
	local binary_name="$2"
	local extract_dir="$3"
	local work_dir="$4"

	local names_file="${work_dir}/tar-names.txt"
	local verbose_file="${work_dir}/tar-verbose.txt"
	tar -tzf "$archive_path" > "$names_file" || die "failed to list tar.gz archive"
	tar -tvzf "$archive_path" > "$verbose_file" || die "failed to inspect tar.gz metadata"

	local line
	while IFS= read -r line; do
		[[ -n "$line" ]] || continue
		[[ "${line:0:1}" == "-" ]] || die "unsafe non-regular entry in tar.gz archive: ${line}"
	done < "$verbose_file"

	local found_binary=0
	while IFS= read -r line; do
		[[ -n "$line" ]] || die "empty entry name in tar.gz archive"
		[[ "$line" != /* && "$line" != \\* ]] || die "unsafe absolute path in tar.gz archive: ${line}"
		[[ "$line" != */* && "$line" != *\\* && "$line" != *:* ]] || die "unsafe nested or drive-prefixed path in tar.gz archive: ${line}"
		[[ "$line" != "." && "$line" != ".." && "$line" != *".."* ]] || die "unsafe traversal entry in tar.gz archive: ${line}"
		if [[ "$line" == "$binary_name" ]]; then
			found_binary=$((found_binary + 1))
		fi
	done < "$names_file"

	local dup
	dup="$(LC_ALL=C sort "$names_file" | uniq -d | head -n 1)"
	[[ -z "$dup" ]] || die "duplicate entry '${dup}' in tar.gz archive"
	[[ "$found_binary" -eq 1 ]] || die "tar.gz archive must contain '${binary_name}' exactly once (found ${found_binary})"

	tar -xzf "$archive_path" -C "$extract_dir" "$binary_name" || die "failed to extract '${binary_name}' from tar.gz archive"
	[[ -f "${extract_dir}/${binary_name}" && ! -L "${extract_dir}/${binary_name}" ]] || die "extracted binary '${binary_name}' is not a regular file"
}

safe_extract_zip() {
	local archive_path="$1"
	local binary_name="$2"
	local extract_dir="$3"
	local work_dir="$4"

	local names_file="${work_dir}/zip-names.txt"
	local verbose_file="${work_dir}/zip-verbose.txt"
	unzip -Z1 "$archive_path" > "$names_file" || die "failed to list zip archive"
	unzip -Z "$archive_path" > "$verbose_file" || die "failed to inspect zip metadata"

	local line
	while IFS= read -r line; do
		case "$line" in
			Archive:*|"Zip file size:"*|*"files,"*"uncompressed,"*) continue ;;
		esac
		[[ -n "$line" ]] || continue
		[[ "${line:0:1}" == "-" ]] || die "unsafe non-regular entry in zip archive: ${line}"
	done < "$verbose_file"

	local found_binary=0
	while IFS= read -r line; do
		[[ -n "$line" ]] || die "empty entry name in zip archive"
		[[ "$line" != /* && "$line" != \\* ]] || die "unsafe absolute path in zip archive: ${line}"
		[[ "$line" != */* && "$line" != *\\* && "$line" != *:* ]] || die "unsafe nested or drive-prefixed path in zip archive: ${line}"
		[[ "$line" != "." && "$line" != ".." && "$line" != *".."* ]] || die "unsafe traversal entry in zip archive: ${line}"
		if [[ "$line" == "$binary_name" ]]; then
			found_binary=$((found_binary + 1))
		fi
	done < "$names_file"

	local dup
	dup="$(LC_ALL=C sort "$names_file" | uniq -d | head -n 1)"
	[[ -z "$dup" ]] || die "duplicate entry '${dup}' in zip archive"
	[[ "$found_binary" -eq 1 ]] || die "zip archive must contain '${binary_name}' exactly once (found ${found_binary})"

	unzip -q -o -d "$extract_dir" "$archive_path" "$binary_name" || die "failed to extract '${binary_name}' from zip archive"
	[[ -f "${extract_dir}/${binary_name}" && ! -L "${extract_dir}/${binary_name}" ]] || die "extracted binary '${binary_name}' is not a regular file"
}

main() {
	local raw_version=""
	local target_os=""
	local target_arch=""
	local target_platform=""
	local expected_commit=""
	local install_dir="/usr/local/bin"
	local verify_only="false"
	local receipt_path=""
	local asset_dir=""
	local archive_bundle=""
	local binary_bundle=""
	local policy_file=""

	while [[ $# -gt 0 ]]; do
		case "$1" in
			--version)
				[[ $# -ge 2 ]] || die "--version requires an argument"
				raw_version="$2"
				shift 2
				;;
			--os)
				[[ $# -ge 2 ]] || die "--os requires an argument"
				target_os="$2"
				shift 2
				;;
			--arch)
				[[ $# -ge 2 ]] || die "--arch requires an argument"
				target_arch="$2"
				shift 2
				;;
			--platform)
				[[ $# -ge 2 ]] || die "--platform requires an argument"
				target_platform="$2"
				shift 2
				;;
			--commit)
				[[ $# -ge 2 ]] || die "--commit requires an argument"
				expected_commit="$2"
				shift 2
				;;
			--install-dir)
				[[ $# -ge 2 ]] || die "--install-dir requires an argument"
				install_dir="$2"
				shift 2
				;;
			--verify-only)
				verify_only="true"
				shift
				;;
			--receipt-path)
				[[ $# -ge 2 ]] || die "--receipt-path requires an argument"
				receipt_path="$2"
				shift 2
				;;
			--asset-dir)
				[[ $# -ge 2 ]] || die "--asset-dir requires an argument"
				asset_dir="$2"
				shift 2
				;;
			--archive-bundle)
				[[ $# -ge 2 ]] || die "--archive-bundle requires an argument"
				archive_bundle="$2"
				shift 2
				;;
			--binary-bundle)
				[[ $# -ge 2 ]] || die "--binary-bundle requires an argument"
				binary_bundle="$2"
				shift 2
				;;
			--policy)
				[[ $# -ge 2 ]] || die "--policy requires an argument"
				policy_file="$2"
				shift 2
				;;
			-h|--help)
				usage
				exit 0
				;;
			*)
				die "unknown argument: $1"
				;;
		esac
	done

	if [[ -n "$target_platform" ]]; then
		[[ "$target_platform" == */* ]] || die "invalid --platform '${target_platform}' (expected <os>/<arch>)"
		target_os="${target_platform%%/*}"
		target_arch="${target_platform#*/}"
	fi

	[[ -n "$raw_version" ]] || die "--version is required"
	[[ -n "$target_os" && -n "$target_arch" ]] || die "explicit --os and --arch (or --platform <os>/<arch>) are required"
	[[ -n "$expected_commit" ]] || die "--commit is required"

	require_cmd jq
	if [[ -n "$policy_file" ]]; then
		load_local_policy "$policy_file"
	fi

	# Normalize and strictly validate version (stable or prerelease).
	local version="${raw_version#server/}"
	version="${version#v}"
	local semver_re='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$'
	[[ "$version" =~ $semver_re ]] || die "invalid semantic version '${raw_version}'"
	local tag="v${version}"
	local server_tag="server/v${version}"

	[[ "$expected_commit" =~ ^[0-9a-f]{40}$ ]] || die "invalid --commit '${expected_commit}' (expected 40 lowercase hex characters)"

	local archive_format binary_name raw_binary_ext
	case "${target_os}/${target_arch}" in
		darwin/amd64|darwin/arm64|linux/amd64|linux/arm64)
			archive_format="tar.gz"
			binary_name="${PROJECT_NAME}"
			raw_binary_ext=""
			;;
		windows/amd64|windows/arm64)
			archive_format="zip"
			binary_name="${PROJECT_NAME}.exe"
			raw_binary_ext=".exe"
			;;
		*)
			die "unsupported platform '${target_os}/${target_arch}' (supported: darwin|linux|windows with amd64|arm64)"
			;;
	esac

	require_cmd cosign
	require_cmd gh
	require_cmd openssl
	if [[ "$archive_format" == "tar.gz" ]]; then
		require_cmd tar
	else
		require_cmd unzip
	fi
	if [[ -z "$asset_dir" ]]; then
		require_cmd curl
	fi

	if [[ -z "$receipt_path" ]]; then
		local config_home="${XDG_CONFIG_HOME:-${HOME}/.config}"
		receipt_path="${config_home}/boveda/verification-receipt.json"
	fi

	local archive_name="${PROJECT_NAME}_${version}_${target_os}_${target_arch}.${archive_format}"
	local sbom_name="${PROJECT_NAME}_${version}_${target_os}_${target_arch}${SBOM_EXTENSION}"
	local raw_binary_subject="${PROJECT_NAME}_${version}_${target_os}_${target_arch}${raw_binary_ext}"

	WORK_DIR="$(mktemp -d)"
	chmod 0700 "$WORK_DIR"
	trap '[[ -n "${WORK_DIR:-}" ]] && rm -rf "$WORK_DIR"' EXIT
	local work_dir="$WORK_DIR"

	local download_dir="${work_dir}/assets"
	mkdir -p "$download_dir"

	if [[ -n "$asset_dir" ]]; then
		local filename
		for filename in "$CHECKSUMS_FILENAME" "$CHECKSUMS_BUNDLE_FILENAME" "$archive_name" "$sbom_name"; do
			[[ -f "${asset_dir}/${filename}" ]] || die "missing required verification asset '${filename}' in '${asset_dir}'"
			cp "${asset_dir}/${filename}" "${download_dir}/${filename}"
		done
	else
		local base_url="https://${TRUSTED_GITHUB_HOST}/${TRUSTED_REPO}/releases/download/${tag}"
		local filename
		for filename in "$CHECKSUMS_FILENAME" "$CHECKSUMS_BUNDLE_FILENAME" "$archive_name" "$sbom_name"; do
			curl -fsSL --proto '=https' --tlsv1.2 -o "${download_dir}/${filename}" "${base_url}/${filename}" \
				|| die "failed to download '${filename}' from ${base_url}"
		done
	fi

	local checksums_path="${download_dir}/${CHECKSUMS_FILENAME}"
	local bundle_path="${download_dir}/${CHECKSUMS_BUNDLE_FILENAME}"
	local archive_path="${download_dir}/${archive_name}"
	local sbom_path="${download_dir}/${sbom_name}"

	# Step 1: Verify checksums.txt signature with cosign and Fulcio X.509 claims.
	cosign verify-blob \
		--bundle "$bundle_path" \
		--certificate-oidc-issuer "$TRUSTED_OIDC_ISSUER" \
		--certificate-identity-regexp "$TRUSTED_CERT_IDENTITY_REGEXP" \
		"$checksums_path" >/dev/null || die "cosign verify-blob failed for ${CHECKSUMS_FILENAME}"

	VERIFIED_CERT_IDENTITY=""
	verify_sigstore_bundle_cert "$bundle_path" "$expected_commit" "$work_dir"

	# Step 2: Strictly parse and validate all 18 expected subjects in checksums.txt.
	validate_and_parse_checksums "$checksums_path" "$version" "$work_dir"
	local checksums_sha256
	checksums_sha256="$(sha256_file "$checksums_path")"

	local expected_archive_sha expected_sbom_sha expected_binary_sha
	expected_archive_sha="$(lookup_checksum "$checksums_path" "$archive_name")" || die "missing archive subject '${archive_name}' in checksums.txt"
	expected_sbom_sha="$(lookup_checksum "$checksums_path" "$sbom_name")" || die "missing SBOM subject '${sbom_name}' in checksums.txt"
	expected_binary_sha="$(lookup_checksum "$checksums_path" "$raw_binary_subject")" || die "missing binary subject '${raw_binary_subject}' in checksums.txt"

	# Step 3: Verify archive and SBOM digests and SPDX content.
	local actual_archive_sha actual_sbom_sha
	actual_archive_sha="$(sha256_file "$archive_path")"
	[[ "$actual_archive_sha" == "$expected_archive_sha" ]] || die "archive '${archive_name}' digest mismatch (got ${actual_archive_sha}, expected ${expected_archive_sha})"

	actual_sbom_sha="$(sha256_file "$sbom_path")"
	[[ "$actual_sbom_sha" == "$expected_sbom_sha" ]] || die "SBOM '${sbom_name}' digest mismatch (got ${actual_sbom_sha}, expected ${expected_sbom_sha})"
	validate_sbom_json "$sbom_path" "$raw_binary_subject" "$version" "$expected_binary_sha"

	# Step 4: Verify archive GitHub provenance attestation.
	verify_gh_attestation "$archive_path" "$actual_archive_sha" "$expected_commit" "$archive_bundle"

	# Step 5: Inspect archive safety and extract only the target binary.
	local extract_dir="${work_dir}/extract"
	mkdir -p "$extract_dir"
	chmod 0700 "$extract_dir"
	if [[ "$archive_format" == "tar.gz" ]]; then
		safe_extract_tar_gz "$archive_path" "$binary_name" "$extract_dir" "$work_dir"
	else
		safe_extract_zip "$archive_path" "$binary_name" "$extract_dir" "$work_dir"
	fi
	local extracted_binary="${extract_dir}/${binary_name}"

	# Step 6: Verify extracted binary digest against uniquely named subject in checksums.txt.
	local actual_binary_sha
	actual_binary_sha="$(sha256_file "$extracted_binary")"
	[[ "$actual_binary_sha" == "$expected_binary_sha" ]] || die "extracted binary '${binary_name}' digest mismatch (got ${actual_binary_sha}, expected ${expected_binary_sha})"

	# Step 7: Verify extracted binary GitHub provenance attestation.
	verify_gh_attestation "$extracted_binary" "$actual_binary_sha" "$expected_commit" "$binary_bundle"

	# Step 8: Atomic install (only after every verification check passed).
	local installed_path=""
	if [[ "$verify_only" != "true" ]]; then
		mkdir -p "$install_dir"
		local final_path="${install_dir}/${binary_name}"
		local staged_install
		staged_install="$(mktemp "${install_dir}/.${binary_name}.install.XXXXXX")"
		cp "$extracted_binary" "$staged_install"
		chmod 0755 "$staged_install"
		local staged_sha
		staged_sha="$(sha256_file "$staged_install")"
		if [[ "$staged_sha" != "$actual_binary_sha" ]]; then
			rm -f "$staged_install"
			die "staged binary digest changed before atomic rename"
		fi
		mv -f "$staged_install" "$final_path" || {
			rm -f "$staged_install"
			die "atomic install move failed for ${final_path}"
		}
		installed_path="$final_path"
	fi

	# Step 9: Atomically emit versioned verification receipt (cached evidence only).
	local receipt_dir
	receipt_dir="$(dirname "$receipt_path")"
	[[ ! -L "$receipt_path" ]] || die "refusing to write receipt through symlink '${receipt_path}'"
	if [[ ! -d "$receipt_dir" ]]; then
		mkdir -p "$receipt_dir"
		chmod 0700 "$receipt_dir"
	fi

	local verified_at
	verified_at="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
	local receipt_tmp
	receipt_tmp="$(mktemp "${receipt_dir}/.verification-receipt.XXXXXX")"
	chmod 0600 "$receipt_tmp"

	jq -n \
		--argjson schema_version "$RECEIPT_SCHEMA_VERSION" \
		--argjson policy_schema_version "$POLICY_SCHEMA_VERSION" \
		--arg tool "$TOOL_NAME" \
		--arg binary_name "$binary_name" \
		--arg binary_path "$installed_path" \
		--arg binary_sha256 "$actual_binary_sha" \
		--arg archive_name "$archive_name" \
		--arg archive_sha256 "$actual_archive_sha" \
		--arg sbom_name "$sbom_name" \
		--arg sbom_sha256 "$actual_sbom_sha" \
		--arg checksums_sha256 "$checksums_sha256" \
		--arg os "$target_os" \
		--arg arch "$target_arch" \
		--arg repository "$TRUSTED_REPO" \
		--arg workflow "$TRUSTED_WORKFLOW" \
		--arg oidc_issuer "$TRUSTED_OIDC_ISSUER" \
		--arg cert_identity "$VERIFIED_CERT_IDENTITY" \
		--arg tag "$tag" \
		--arg server_tag "$server_tag" \
		--arg version "$version" \
		--arg commit "$expected_commit" \
		--arg verified_at "$verified_at" \
		'
		{
			schema_version: $schema_version,
			evidence_kind: "cached_verification_receipt",
			policy_schema_version: $policy_schema_version,
			tool: $tool,
			binary_name: $binary_name,
			binary_sha256: $binary_sha256,
			archive_name: $archive_name,
			archive_sha256: $archive_sha256,
			sbom_name: $sbom_name,
			sbom_sha256: $sbom_sha256,
			checksums_sha256: $checksums_sha256,
			os: $os,
			arch: $arch,
			repository: $repository,
			workflow: $workflow,
			oidc_issuer: $oidc_issuer,
			certificate_identity: $cert_identity,
			tag: $tag,
			server_tag: $server_tag,
			version: $version,
			commit: $commit,
			verified_at: $verified_at
		} + (if $binary_path != "" then { binary_path: $binary_path } else {} end)
		' > "$receipt_tmp"

	mv -f "$receipt_tmp" "$receipt_path"

	if [[ "$verify_only" == "true" ]]; then
		printf 'Verified %s (%s/%s, commit %s, sha256 %s). Receipt written to %s\n' \
			"$tag" "$target_os" "$target_arch" "$expected_commit" "$actual_binary_sha" "$receipt_path"
	else
		printf 'Verified and installed %s (%s/%s, commit %s, sha256 %s) to %s. Receipt written to %s\n' \
			"$tag" "$target_os" "$target_arch" "$expected_commit" "$actual_binary_sha" "$installed_path" "$receipt_path"
	fi
}

main "$@"

#!/usr/bin/env bash
# Copyright (c) 2026 Cafecito Games LLC
# SPDX-License-Identifier: MIT

set -euo pipefail

device_family="${IOS_DEVICE_FAMILY:-iphone}"

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --device)
            if [[ "$#" -lt 2 ]]; then
                echo "Usage: $0 [--device iphone|ipad]" >&2
                exit 64
            fi
            device_family="$2"
            shift 2
            ;;
        --device=*)
            device_family="${1#--device=}"
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--device iphone|ipad]" >&2
            exit 0
            ;;
        *)
            echo "Unknown option: $1 (expected --device iphone|ipad)" >&2
            exit 64
            ;;
    esac
done

if [[ -n "${IOS_DESTINATION:-}" ]]; then
    printf '%s\n' "${IOS_DESTINATION}"
    exit 0
fi

IOS_DEVICE_FAMILY="${device_family}" python3 - <<'PY'
import json
import os
import re
import subprocess
import sys

family = os.environ.get("IOS_DEVICE_FAMILY", "iphone").strip().lower()
if family == "iphone":
    needle = "iPhone"
elif family == "ipad":
    needle = "iPad"
else:
    sys.stderr.write(
        f"error: unsupported device family {family!r} (expected 'iphone' or 'ipad')\n"
    )
    sys.exit(64)

raw = subprocess.check_output(
    ["xcrun", "simctl", "list", "devices", "available", "-j"],
    text=True,
)
payload = json.loads(raw)

MIN_IOS_VERSION = (26, 0)

def runtime_version(runtime_key: str) -> tuple[int, ...]:
    match = re.search(r"SimRuntime\.iOS-([0-9-]+)$", runtime_key)
    if not match:
        return ()
    parts = [int(part) for part in match.group(1).split("-")]
    if len(parts) == 1:
        parts.append(0)
    return tuple(parts)

candidates = []
for runtime_key, devices in payload.get("devices", {}).items():
    version = runtime_version(runtime_key)
    if not version or version[:2] < MIN_IOS_VERSION:
        continue
    for device in devices:
        if not device.get("isAvailable", False):
            continue
        name = device.get("name", "")
        if needle not in name:
            continue
        udid = device.get("udid")
        if not udid:
            continue
        is_booted = 1 if device.get("state") == "Booted" else 0
        candidates.append((is_booted, version, name, udid))

if not candidates:
    sys.stderr.write(
        f"error: no available {needle} iOS 26.0+ Simulator found (set IOS_DESTINATION to override)\n"
    )
    sys.exit(1)

candidates.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
_, _, _, chosen_udid = candidates[0]
print(f"platform=iOS Simulator,id={chosen_udid}")
PY

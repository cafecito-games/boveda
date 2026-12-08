#!/usr/bin/env python3
# Copyright (c) 2026 Cafecito Games LLC
# SPDX-License-Identifier: MIT

"""Generate the 1024x1024 opaque AppIcon PNG for Boveda iOS.

Renders a geometric vault/shield/keyhole emblem aligned with Boveda's
dark-first palette (#0b1220 ground, #38bdf8 sky accent, #f8fafc slate white)
via ``rsvg-convert`` and flattens it to an opaque 8-bit sRGB PNG (no alpha
channel) as required by App Store Connect.
"""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
import tempfile

from PIL import Image

ICON_SIZE = 1024

ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">
  <defs>
    <!-- Deep Boveda ground with subtle radial highlight -->
    <radialGradient id="bgGlow" cx="50%" cy="38%" r="64%">
      <stop offset="0%" stop-color="#192A47" />
      <stop offset="46%" stop-color="#0E182B" />
      <stop offset="82%" stop-color="#0B1220" />
      <stop offset="100%" stop-color="#070C16" />
    </radialGradient>

    <!-- Soft ambient glow behind the central vault emblem -->
    <radialGradient id="coreGlow" cx="50%" cy="48%" r="36%">
      <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.34" />
      <stop offset="48%" stop-color="#38BDF8" stop-opacity="0.11" />
      <stop offset="100%" stop-color="#38BDF8" stop-opacity="0.0" />
    </radialGradient>

    <!-- Metallic crisp slate-white gradient for the outer shield bezel -->
    <linearGradient id="shieldStroke" x1="18%" y1="8%" x2="82%" y2="94%">
      <stop offset="0%" stop-color="#F8FAFC" />
      <stop offset="48%" stop-color="#E2E8F0" />
      <stop offset="100%" stop-color="#94A3B8" />
    </linearGradient>

    <!-- Recessed interior vault chamber -->
    <linearGradient id="shieldFill" x1="50%" y1="12%" x2="50%" y2="92%">
      <stop offset="0%" stop-color="#15233C" />
      <stop offset="55%" stop-color="#0D1628" />
      <stop offset="100%" stop-color="#080E1A" />
    </linearGradient>

    <!-- Sky-blue accent gradient for the vault ring and keyhole -->
    <linearGradient id="accentMetal" x1="20%" y1="0%" x2="80%" y2="100%">
      <stop offset="0%" stop-color="#7DD3FC" />
      <stop offset="52%" stop-color="#38BDF8" />
      <stop offset="100%" stop-color="#0284C7" />
    </linearGradient>

    <!-- Crisp white-to-sky highlight for the keyhole mark -->
    <linearGradient id="keyholeFill" gradientUnits="userSpaceOnUse" x1="512" y1="422" x2="512" y2="580">
      <stop offset="0%" stop-color="#F8FAFC" />
      <stop offset="42%" stop-color="#7DD3FC" />
      <stop offset="100%" stop-color="#38BDF8" />
    </linearGradient>
  </defs>

  <!-- Opaque full-bleed Boveda #0b1220 backdrop -->
  <rect x="0" y="0" width="1024" height="1024" fill="#0B1220" />
  <rect x="0" y="0" width="1024" height="1024" fill="url(#bgGlow)" />

  <!-- Subtle precision dial rings in the background -->
  <g fill="none" stroke-linecap="round">
    <circle cx="512" cy="500" r="416" stroke="#1C2C47" stroke-width="3" opacity="0.7" />
    <circle cx="512" cy="500" r="356" stroke="#223657" stroke-width="3" stroke-dasharray="10 18" opacity="0.65" />
  </g>

  <!-- Subtle ambient sky glow -->
  <circle cx="512" cy="492" r="320" fill="url(#coreGlow)" />

  <!-- Architectural geometric vault shield -->
  <path
    d="M 512 152 L 788 256 V 512 C 788 694 670 816 512 876 C 354 816 236 694 236 512 V 256 Z"
    fill="url(#shieldFill)"
    stroke="url(#shieldStroke)"
    stroke-width="24"
    stroke-linejoin="round"
  />

  <!-- Inner hairline accent contour inside the shield -->
  <path
    d="M 512 198 L 744 285 V 508 C 744 662 644 768 512 822 C 380 768 280 662 280 508 V 285 Z"
    fill="none"
    stroke="#38BDF8"
    stroke-opacity="0.32"
    stroke-width="5"
    stroke-linejoin="round"
  />

  <!-- Vault locking wheel ring -->
  <circle
    cx="512"
    cy="492"
    r="152"
    fill="#09111F"
    stroke="url(#accentMetal)"
    stroke-width="18"
  />

  <!-- Inner calibrated ring -->
  <circle
    cx="512"
    cy="492"
    r="116"
    fill="none"
    stroke="#F8FAFC"
    stroke-opacity="0.18"
    stroke-width="4"
  />

  <!-- Four cardinal vault locking bolts -->
  <g fill="#F8FAFC">
    <rect x="502" y="308" width="20" height="52" rx="10" />
    <rect x="502" y="624" width="20" height="52" rx="10" />
    <rect x="328" y="482" width="52" height="20" rx="10" />
    <rect x="644" y="482" width="52" height="20" rx="10" />
  </g>

  <!-- Four subtle diagonal precision ticks -->
  <g stroke="#38BDF8" stroke-opacity="0.72" stroke-width="8" stroke-linecap="round">
    <line x1="406" y1="386" x2="424" y2="404" />
    <line x1="618" y1="386" x2="600" y2="404" />
    <line x1="406" y1="598" x2="424" y2="580" />
    <line x1="618" y1="598" x2="600" y2="580" />
  </g>

  <!-- Central geometric keyhole mark -->
  <g fill="url(#keyholeFill)">
    <circle cx="512" cy="462" r="40" />
    <path d="M 488 486 L 536 486 L 548 564 C 549 573 542 580 533 580 L 491 580 C 482 580 475 573 476 564 Z" />
  </g>
</svg>
"""


def render_icon(output_path: pathlib.Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = pathlib.Path(tmpdir)
        svg_path = tmp / "AppIcon.svg"
        rgba_path = tmp / "AppIcon-rgba.png"
        svg_path.write_text(ICON_SVG, encoding="utf-8")

        subprocess.run(
            [
                "rsvg-convert",
                "-w",
                str(ICON_SIZE),
                "-h",
                str(ICON_SIZE),
                "-o",
                str(rgba_path),
                str(svg_path),
            ],
            check=True,
        )

        # Composite onto opaque #0B1220 Boveda ground so the output PNG
        # has RGB mode (no alpha channel), as required by App Store Connect.
        with Image.open(rgba_path) as img:
            rgba = img.convert("RGBA")
            background = Image.new("RGBA", (ICON_SIZE, ICON_SIZE), (11, 18, 32, 255))
            composited = Image.alpha_composite(background, rgba).convert("RGB")
            composited.save(output_path, format="PNG", optimize=True)

    with Image.open(output_path) as verified:
        if verified.size != (ICON_SIZE, ICON_SIZE):
            raise RuntimeError(f"Expected {ICON_SIZE}x{ICON_SIZE}, got {verified.size}")
        if verified.mode != "RGB":
            raise RuntimeError(f"Expected opaque RGB PNG, got mode {verified.mode}")


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    default_out = (
        repo_root
        / "ios"
        / "App"
        / "Resources"
        / "Assets.xcassets"
        / "AppIcon.appiconset"
        / "AppIcon.png"
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=default_out,
        help=f"Output PNG path (default: {default_out})",
    )
    args = parser.parse_args()
    render_icon(args.output)
    print(f"Generated opaque {ICON_SIZE}x{ICON_SIZE} AppIcon at {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

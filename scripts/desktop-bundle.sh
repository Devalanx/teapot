#!/usr/bin/env bash
# Build the desktop app bundles that the Linux release packages carry next to the
# teapot binary: build/desktop/<os>_<arch>/desktop/{electron,app}. Electron comes
# from its official GitHub release, checked against the release's SHASUMS256.txt.
# Run by GoReleaser (before hook). macOS and Windows packages are CLI-only for now.
set -euo pipefail
cd "$(dirname "$0")/.."

V=$(python3 -c "import json;print(json.load(open('desktop/package-lock.json'))['packages']['node_modules/electron']['version'])")
OUT=build/desktop
CACHE=build/electron-cache
mkdir -p "$CACHE"
rm -rf "$OUT"

base="https://github.com/electron/electron/releases/download/v$V"
[ -s "$CACHE/SHASUMS256-$V.txt" ] || curl -fsSL "$base/SHASUMS256.txt" -o "$CACHE/SHASUMS256-$V.txt"

for t in linux:amd64:x64 linux:arm64:arm64; do
  IFS=: read -r os arch earch <<<"$t"
  zip="electron-v$V-$os-$earch.zip"
  [ -s "$CACHE/$zip" ] || curl -fsSL "$base/$zip" -o "$CACHE/$zip"
  want=$(grep " \*$zip\$" "$CACHE/SHASUMS256-$V.txt" | cut -d' ' -f1)
  got=$(sha256sum "$CACHE/$zip" | cut -d' ' -f1)
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "checksum mismatch for $zip" >&2; rm -f "$CACHE/$zip"; exit 1; }

  d="$OUT/${os}_$arch/desktop"
  mkdir -p "$d/electron" "$d/app"
  unzip -q "$CACHE/$zip" -d "$d/electron"
  # Without setuid root this helper only gets in the way: Electron then uses the
  # kernel's user namespaces for its sandbox. The deb/rpm install it setuid instead.
  mv "$d/electron/chrome-sandbox" "$OUT/${os}_$arch/chrome-sandbox"
  cp desktop/{main.js,preload.js,unlock.html,icon.png,package.json} "$d/app/"
done
echo "desktop bundles: Electron $V → $OUT"

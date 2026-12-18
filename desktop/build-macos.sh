#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
# Build ExtraTunnel.app and ExtraTunnel-<version>-<arch>.dmg into desktop/dist.
#
#   sh desktop/build-macos.sh                 ad-hoc signed: runs on this Mac, other Macs will warn (see RELEASING.md)
#   CODESIGN_IDENTITY="Developer ID Application: Name (TEAMID)" sh desktop/build-macos.sh      signed for release
#   sh desktop/build-macos.sh --no-dmg        the app only
#   sh desktop/build-macos.sh --dmg-only      make the disk image again from the app already in desktop/dist
#                                             (after stapling a notarisation ticket to it, see RELEASING.md)
#
# Needs: the Python environment in app/.venv with the app's dependencies and PyInstaller
#   uv pip install --python app/.venv/bin/python -e "app[detector,mcp,desktop]"
# Uses about 450 MB of disk while it runs and leaves about 200 MB in desktop/dist.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
PY="${PYTHON:-$ROOT/app/.venv/bin/python}"
DIST="$HERE/dist"
WORK="$HERE/build"
APP="$DIST/ExtraTunnel.app"
IDENTITY="${CODESIGN_IDENTITY:-}"
MAKE_DMG=1
MAKE_APP=1
[ "${1:-}" = "--no-dmg" ] && MAKE_DMG=0
[ "${1:-}" = "--dmg-only" ] && MAKE_APP=0

[ -x "$PY" ] || { echo "No Python at $PY. Set PYTHON, or create app/.venv (see desktop/README.md)." >&2; exit 1; }
"$PY" -c "import PyInstaller" 2>/dev/null || { echo "PyInstaller is not installed in $PY." >&2; exit 1; }
VERSION=$("$PY" -c "import sys; sys.path.insert(0, '$ROOT/app'); from extratunnel.config import VERSION; print(VERSION)")
ARCH=$(uname -m)

echo "== ExtraTunnel $VERSION for macOS ($ARCH)"
if [ "$MAKE_APP" = 1 ]; then
  echo "== removing the previous build"
  rm -rf "$DIST" "$WORK"

  echo "== icons"
  "$PY" "$HERE/icons/make_icons.py" >/dev/null

  echo "== freezing with PyInstaller"
  CODESIGN_IDENTITY="$IDENTITY" "$PY" -m PyInstaller "$HERE/extratunnel.spec" --distpath "$DIST" --workpath "$WORK" --noconfirm --log-level WARN
  rm -rf "$WORK" "$DIST/ExtraTunnel"          # intermediates, and the plain-folder copy of what is now inside the app

  echo "== signing"
  if [ -n "$IDENTITY" ]; then
    # Inside out: every library first, then the app, with the hardened runtime notarisation asks for.
    find "$APP" -type f \( -name "*.dylib" -o -name "*.so" -o -perm -111 \) -print0 |
      xargs -0 codesign --force --timestamp --options runtime --entitlements "$HERE/macos/entitlements.plist" --sign "$IDENTITY" 2>/dev/null || true
    codesign --force --timestamp --options runtime --entitlements "$HERE/macos/entitlements.plist" --sign "$IDENTITY" "$APP"
  else
    codesign --force --deep --sign - "$APP"
  fi
  codesign --verify --deep --strict "$APP"
  codesign -dv "$APP" 2>&1 | grep -E "^(Identifier|Signature|TeamIdentifier)" || true
else
  [ -d "$APP" ] || { echo "There is no $APP to package. Build it first." >&2; exit 1; }
  rm -f "$DIST"/ExtraTunnel-*.dmg
fi

if [ "$MAKE_DMG" = 1 ]; then
  echo "== disk image"
  DMG="$DIST/ExtraTunnel-$VERSION-$ARCH.dmg"
  STAGE=$(mktemp -d "$DIST/stage.XXXXXX")
  mv "$APP" "$STAGE/"                         # moved, not copied: disk space is short on build machines too
  ln -s /Applications "$STAGE/Applications"
  hdiutil create -volname "ExtraTunnel" -srcfolder "$STAGE" -ov -format UDZO -imagekey zlib-level=9 "$DMG" >/dev/null
  mv "$STAGE/ExtraTunnel.app" "$APP"
  rm -rf "$STAGE"
  [ -n "$IDENTITY" ] && codesign --force --timestamp --sign "$IDENTITY" "$DMG"
  echo "disk image: $DMG ($(du -h "$DMG" | cut -f1))"
fi
echo "app:        $APP ($(du -sh "$APP" | cut -f1))"

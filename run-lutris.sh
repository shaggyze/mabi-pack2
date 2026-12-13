#!/usr/bin/env sh
# Lutris wrapper: same as run-wine.sh but honours the WINEPREFIX Lutris exports.
# In Lutris: System options -> "Command prefix" = this script, or add it as a
# "Wine" runner script with the game's prefix already exported.
set -e
cd "$(dirname "$0")"
if [ -z "${WINEPREFIX:-}" ]; then
  echo "WINEPREFIX is not set - run this from Lutris (it exports the game's prefix) or set it yourself" >&2
  exit 1
fi
EXE="release/mabi-patcher-win-x86_64.exe"
[ -f "$EXE" ] || EXE="target/release/mabi-patcher.exe"
if [ -n "${LUTRIS_WINE:-}" ]; then exec "$LUTRIS_WINE" "$EXE" "$@"; fi
exec wine "$EXE" "$@"

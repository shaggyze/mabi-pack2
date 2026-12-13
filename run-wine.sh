#!/usr/bin/env sh
# Run the Windows CLI inside Wine with the DLL overrides Mabinogi needs.
# Usage: ./run-wine.sh <args passed to mabi-patcher.exe>
set -e
cd "$(dirname "$0")"
export WINEPREFIX="${WINEPREFIX:-$HOME/.wine}"
for dll in vcruntime140 vcruntime140_1 msvcp140 concrt140 dbghelp; do
  wine reg add 'HKCU\Software\Wine\DllOverrides' /v "$dll" /t REG_SZ /d 'native,builtin' /f >/dev/null 2>&1 || true
done
EXE="release/mabi-patcher-win-x86_64.exe"
[ -f "$EXE" ] || EXE="target/release/mabi-patcher.exe"
exec wine "$EXE" "$@"

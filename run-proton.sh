#!/usr/bin/env sh
# Same hand-off, but through a Proton build instead of system Wine.
# Usage: PROTON_DIR=~/.steam/steam/steamapps/common/Proton\ 9.0 ./run-proton.sh <args>
set -e
cd "$(dirname "$0")"
: "${PROTON_DIR:?set PROTON_DIR to the Proton directory}"
export STEAM_COMPAT_DATA_PATH="${STEAM_COMPAT_DATA_PATH:-$HOME/.proton-mabi-patcher}"
export STEAM_COMPAT_CLIENT_INSTALL_PATH="${STEAM_COMPAT_CLIENT_INSTALL_PATH:-$HOME/.steam/steam}"
mkdir -p "$STEAM_COMPAT_DATA_PATH"
EXE="$PWD/release/mabi-patcher-win-x86_64.exe"
[ -f "$EXE" ] || EXE="$PWD/target/release/mabi-patcher.exe"
exec "$PROTON_DIR/proton" run "$EXE" "$@"

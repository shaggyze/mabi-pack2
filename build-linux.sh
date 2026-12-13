#!/usr/bin/env sh
# Linux natives: CLI (archive tools + NXL patcher + launcher) and the Tauri GUI.
# The GUI needs --features tauri/custom-protocol so gui/dist is bundled instead of
# pointing at http://localhost:1420.
set -e
cd "$(dirname "$0")"
ROOT="$(pwd)"
mkdir -p release gui/dist

echo "[1/4] frontend"
( cd gui && npm install --no-audit --no-fund && npm run build )

echo "[2/4] linux CLI"
cargo build --release --bin mabi-patcher
cp target/release/mabi-patcher release/mabi-patcher-linux-x86_64

echo "[3/4] linux GUI"
cargo build --manifest-path gui/src-tauri/Cargo.toml --release --features tauri/custom-protocol
cp gui/src-tauri/target/release/mabi-patcher release/mabi-patcher-gui-linux-x86_64

echo "[4/4] done"
ls -l release/mabi-patcher-linux-x86_64 release/mabi-patcher-gui-linux-x86_64

#!/usr/bin/env sh
# Cross-compile the Windows CLI with mingw-w64 (gnu target) instead of the msvc/xwin path.
# Needs: rustup target add x86_64-pc-windows-gnu + mingw-w64 installed.
set -e
cd "$(dirname "$0")"
rustup target add x86_64-pc-windows-gnu >/dev/null 2>&1 || true
cargo build --release --target x86_64-pc-windows-gnu --bin mabi-patcher
mkdir -p release
cp target/x86_64-pc-windows-gnu/release/mabi-patcher.exe release/mabi-patcher-win-mingw-x86_64.exe
echo "Built release/mabi-patcher-win-mingw-x86_64.exe"

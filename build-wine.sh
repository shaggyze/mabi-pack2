#!/usr/bin/env sh
# Wine hand-off pair: the native Linux CLI plus a cross-compiled Windows CLI that sits
# next to it (Linux does the Nexon HTTPS auth, then hands the passport to the .exe inside
# Wine so Wine's Schannel never times out).
set -e
cd "$(dirname "$0")"
mkdir -p release

echo "[1/3] linux CLI (drives the launch)"
cargo build --release --bin mabi-patcher
cp target/release/mabi-patcher release/mabi-patcher-linux-x86_64

echo "[2/3] windows CLI via cargo-xwin (msvc)"
if ! command -v cargo-xwin >/dev/null 2>&1; then
  echo "  installing cargo-xwin ..."; cargo install cargo-xwin --locked
fi
rustup target add x86_64-pc-windows-msvc >/dev/null 2>&1 || true
cargo xwin build --release --target x86_64-pc-windows-msvc --bin mabi-patcher
cp target/x86_64-pc-windows-msvc/release/mabi-patcher.exe target/release/mabi-patcher.exe
cp target/x86_64-pc-windows-msvc/release/mabi-patcher.exe release/mabi-patcher-win-x86_64.exe

echo "[3/3] done - keep both files together when copying to a Wine prefix"
ls -l release/mabi-patcher-linux-x86_64 release/mabi-patcher-win-x86_64.exe

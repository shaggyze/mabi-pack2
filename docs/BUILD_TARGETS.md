# Build targets

One source tree, several artefacts. Which crate you build decides what you get:

| target | command | artefact |
|---|---|---|
| Windows GUI | `build-windows.bat [skip-install] [nobundle] [nopause]` | `mabi-patcher.exe` + installers in `gui/src-tauri/target/release/release/` (`gui/src-tauri` crate, MSVC) |
| Linux CLI | `./build-linux.sh` | `release/mabi-patcher-linux-x86_64` (root crate) |
| Linux GUI | `./build-linux.sh` | `release/mabi-patcher-gui-linux-x86_64` (needs `--features tauri/custom-protocol`) |
| Wine hand-off pair | `./build-wine.sh` | native Linux CLI **plus** `mabi-patcher.exe` (msvc via cargo-xwin) - keep both together |
| Windows CLI via mingw (optional; not in releases) | `./build-mingw.sh` | `release/mabi-patcher-win-mingw-x86_64.exe` |
| Run under Wine | `./run-wine.sh <args>` | applies the vcruntime/msvcp/dbghelp native overrides first |
| Run under Proton | `PROTON_DIR=... ./run-proton.sh <args>` | uses Proton's wine with a private compat data path |
| Run under Lutris | `./run-lutris.sh <args>` | uses the WINEPREFIX/LUTRIS_WINE Lutris exports |

## Why the binaries differ in size

They are different crates with different profiles:

* root `Cargo.toml`: `opt-level = 3, lto = true, codegen-units = 1, panic = "abort", strip = true`
  -> the **CLI** (`mabi-patcher`, ~33 MB: archive tools, NXL patcher, launcher, Wine hand-off).
* `gui/src-tauri/Cargo.toml`: `opt-level = 3, lto = false, codegen-units = 16, panic = "abort"`, **no strip**
  -> the **GUI** (~20 MB). Adding `strip = true` there would shrink it further; leaving LTO off keeps
  GUI builds fast.

So a 33 MB extensionless Linux binary next to a 20 MB `mabi-patcher.exe` is expected - they are the CLI
and the GUI, not two builds of the same thing.

## Notes

* The Windows GUI and installers are built with the MSVC toolchain on Windows. The `x86_64-pc-windows-gnu` target is only for the optional `build-mingw.sh` CLI cross-compile; releases and the Linux installer use the MSVC Windows build plus the native Linux binaries, so the GNU build is not required.
* Installers are compiled by Tauri's bundler into `gui/src-tauri/target/release/bundle/nsis` and `.../bundle/msi`, then the npm `posttauri` hook (`gui/rename-bundles.mjs`) renames them to `gui/src-tauri/target/release/release/mabi-patcher-setup.exe` and `mabi-patcher-setup.msi`. `build2.bat` copies only `mabi-patcher.exe` to the repo root.
* Every launcher/patcher fix lives in the shared `src/launcher/*` core, so rebuilding any target picks
  them all up - there is no per-platform patch list to maintain.
* `gui/dist` must be rebuilt (`npm run build`) before the Linux GUI, because the Linux Tauri build
  bundles `dist` at compile time via `tauri/custom-protocol`.
* The Linux installer (`scripts/install.sh`) fetches the native GUI (`mabi-patcher-gui-linux-x86_64`,
  or one of its fallback names) and the Windows helper (`mabi-patcher-win-x86_64.exe`, or
  `mabi-patcher.exe`) from the site folder, so publish both `./build-linux.sh` and `./build-wine.sh`
  outputs (plus `install.sh` and `favicon.png`). The Windows helper may also be the full Windows GUI
  exe: it accepts the same `launch --session-file` / CLI arguments.

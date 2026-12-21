# Running Mabinogi with `mabi-patcher` (Linux / Wine & Proton)

This guide covers installing, building and launching Mabinogi (`Client.exe` + NGS /
`BlackCipher64.aes`) with `mabi-patcher` (`mabi-pack2`) on Linux under Wine or
Proton, and the differences from Windows.

---

## Installing on Linux

The NSIS/MSI installers are Windows-only. On Linux, `scripts/install.sh` installs and
configures everything for the current user; no root prompt is needed unless you ask it to
install system Wine with the package manager.

```sh
curl -fsSL https://shaggyze.website/mabipatcher/install.sh | bash
```

The installer:

1. Installs the native Linux binary as `<install>/mabi-patcher` (`~/.local/share/mabi-patcher`, or `$XDG_DATA_HOME/mabi-patcher` when `XDG_DATA_HOME` is set; symlinked as `~/.local/bin/mabi-patcher`) and the Windows helper as `<install>/mabi-patcher.exe` next to it.
2. Finds the runner and prefix:
   - honours an existing `wine.env` (unless `MABI_PATCHER_FORCE_SETUP=1`) and explicit `MABI_WINE`/`WINE`/`MABI_WINE_KIND`;
   - otherwise looks for an existing Mabinogi install in any of the layouts `detect.rs` knows (`Nexon/Library/mabinogi`, `Nexon/Mabinogi`, the `Program Files` variants, `appdata/Client.exe` or `Client.exe` directly) across `~/.wine`, the mabi-patcher prefixes, `~/.local/share/*/pfx`, Steam `compatdata`, and the patcher/profile config, so it reuses the install and prefix instead of creating a second one; a game inside a Proton `*/pfx` is never handed to system Wine as its prefix;
   - for a fresh setup prefers an installed Proton (GE-Proton/custom first, then Steam Proton), then system Wine, then a downloaded GE-Proton 11-17 build (`~/.local/share/mabi-patcher/proton`), and only then installs system Wine via the package manager (`MABI_PATCHER_INSTALL_WINE=1` forces that, `0` disables it).
3. Creates the prefix if needed, runs `wineboot --init` (Wine) or `proton run cmd /c exit` (Proton), and sets the Mabinogi DLL overrides in `HKCU\Software\Wine\DllOverrides`:
   `vcruntime140`, `vcruntime140_1`, `msvcp140`, `concrt140`, `dbghelp` = `native,builtin`.
4. Writes `~/.config/mabi-patcher/wine.env` (override `MABI_WINE_ENV_FILE`) and creates the default game folder `<prefix>/drive_c/Nexon/Library/mabinogi/appdata`. The app reads that file automatically; no environment variables are needed for the GUI or CLI.

```ini
MABI_WINE='/home/you/.local/share/mabi-patcher/proton/GE-Proton11-17-x86_64/proton'
MABI_WINE_KIND='proton'
WINEPREFIX='/home/you/.local/share/mabi-patcher/proton-compat/pfx'
STEAM_COMPAT_DATA_PATH='/home/you/.local/share/mabi-patcher/proton-compat'
STEAM_COMPAT_CLIENT_INSTALL_PATH='/home/you/.steam/root'
MABI_WINE_EXE='/home/you/.local/share/mabi-patcher/mabi-patcher.exe'
MABI_GAME_PATH='/home/you/.local/share/mabi-patcher/proton-compat/pfx/drive_c/Nexon/Library/mabinogi/appdata'
```

`STEAM_COMPAT_CLIENT_INSTALL_PATH` is always written for Proton: GE-Proton's `proton run` requires it even on a Steam-less machine, so it falls back to `$HOME/.steam/root` (the directory does not have to exist). The install folder default is `${XDG_DATA_HOME:-$HOME/.local/share}/mabi-patcher`; profile/config hints are read from both `$XDG_CONFIG_HOME` and `~/.config`.

For a fresh Wine prefix the game folder is `<install>/prefix/drive_c/Nexon/Library/mabinogi/appdata` (usually `~/.local/share/mabi-patcher/prefix/...`). After installing, run `mabi-patcher wine-info` to see the chosen runner, prefix, helper and env file, and start the GUI from the desktop entry (or `mabi-patcher`). The GUI uses the recorded game folder by default, so you can sign in and patch without picking a folder; you can still change it in the launcher/profile settings.

Useful options (environment variables, so they work with the `curl | bash` one-liner; the full list is at the top of [`scripts/install.sh`](../scripts/install.sh)):

| variable | effect |
|---|---|
| `MABI_PATCHER_RUNNER` | `auto` (default), `proton` or `wine`: force Proton or system Wine |
| `MABI_PATCHER_PROTON_DIR=<dir>` | use an existing Proton/GE-Proton directory |
| `MABI_PATCHER_PROTON_URL=<url>` | download GE-Proton from another `.tar.gz` |
| `MABI_PATCHER_WINE=<file>` | use another Wine binary |
| `MABI_PATCHER_PREFIX=<dir>` / `MABI_PATCHER_COMPAT=<dir>` | explicit Wine prefix / Proton compat dir |
| `MABI_PATCHER_GAME_PATH=<dir>` | game appdata folder to record |
| `MABI_PATCHER_INSTALL_WINE` | `auto` (default), `0` or `1`: system Wine install policy |
| `MABI_PATCHER_SKIP_WINE_SETUP=1` | install files only, skip runner/prefix setup |
| `MABI_PATCHER_FORCE_SETUP=1` | ignore an existing `wine.env` and detect/configure afresh |

### Launch auto-detection

At launch (and in hooks / `mabi-patcher wine-info`) the app resolves the hand-off in this order: process environment → `wine.env` → auto-detection (Proton for a game already inside a Proton prefix; otherwise system Wine; otherwise the best Proton with a dedicated compat dir). A Proton `proton` script is run as `proton run mabi-patcher.exe launch ...`; a wrapper such as the legacy `proton-wine` script is run directly and keeps its own prefix defaults. The app initialises the prefix and applies the DLL overrides only if they are missing.

Process-environment values (`WINEPREFIX`, `STEAM_COMPAT_DATA_PATH`, `MABI_GAME_PATH`, `MABI_WINE_EXE`, `MABI_WINE`/`WINE`, ...) are treated as explicit options when the matching `MABI_PATCHER_*` variable is unset; `MABI_PATCHER_*` wins. A `MABI_WINE` that is a `proton` script or `proton-*` wrapper is classified as Proton, and wrappers keep their own prefix (no `wineboot`/overrides from the installer). System Wine is never pointed at a Proton `*/pfx` as its prefix: if the only game lives there and no Proton is available, the installer uses a dedicated Wine prefix and keeps the game via its `Z:` path.

The manual/dev-machine setup below is still supported and is what the installer automates.

---

## 1. Prerequisites (Linux / Wine)

1. **System packages**:
   - `wine` (tested on `wine-10.0`), `mingw-w64`, `cmake`, `ninja-build`, `lld`, `llvm`, `clang`
   - Tauri 2 GUI dependencies (Debian/Ubuntu):
     ```bash
     sudo apt-get install -y libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libsoup-3.0-dev
     ```
2. **Rust toolchain (`rustup`)**:
   - Use `rustup` (`~/.cargo/bin`) rather than an older distro `rustc`.
   - To cross-compile the Windows `mabi-patcher.exe` helper from Linux:
     ```bash
     rustup target add x86_64-pc-windows-msvc
     cargo install cargo-xwin --locked
     ```
3. **Wine prefix DLL overrides (`~/.wine`)**:
   - Mabinogi ships `vcruntime140.dll`, `vcruntime140_1.dll`, `msvcp140.dll`, `concrt140.dll`, and `dbghelp.dll` in `appdata\`.
   - Wine must be told to load the **native** versions (`native,builtin`), otherwise `Client.exe` crashes with `__default_crash_handler` / DLL errors:
     ```bash
     for dll in vcruntime140 vcruntime140_1 msvcp140 concrt140 dbghelp; do
       wine reg add 'HKCU\Software\Wine\DllOverrides' /v "$dll" /t REG_SZ /d 'native,builtin' /f
     done
     ```
   - Do **not** leave a broken/stale custom `nps64.dll` / `nps64.dat` in `appdata\`; keep Nexon's stock `nps64.dll` (`mabi-patcher update --only nps64.dll`).

---

## 2. Building `mabi-patcher` (CLI, GUI, and Wine Helper)

From the repository root:

1. **Linux CLI**:
   ```bash
   cargo build --release --bin mabi-patcher
   ```
2. **Windows CLI (`mabi-patcher.exe`, required next to the Linux binary for Wine launch hand-off)**:
   ```bash
   cargo xwin build --release --target x86_64-pc-windows-msvc --bin mabi-patcher
   cp target/x86_64-pc-windows-msvc/release/mabi-patcher.exe target/release/mabi-patcher.exe
   ```
   *(Linux `wine::launch` performs Nexon HTTPS auth/config requests natively on Linux and passes `pre_launch_passport` + `pre_launch_args` in the session hand-off file so `mabi-patcher.exe` inside Wine doesn't hit Wine Schannel timeouts.)*
3. **Linux Tauri GUI** (must include `--features tauri/custom-protocol` so `dist/` is bundled instead of `http://localhost:1420`):
   ```bash
   cd gui
   npm install
   npm run build
   cargo build --manifest-path src-tauri/Cargo.toml --release --features tauri/custom-protocol
   ```
4. **Symlinks in `~/.local/bin`**:
   ```bash
   mkdir -p ~/.local/bin
   ln -sf "$PWD/target/release/mabi-patcher" ~/.local/bin/mabi-patcher
   ln -sf "$PWD/target/release/mabi-patcher.exe" ~/.local/bin/mabi-patcher.exe
   ```

---

## 3. Community mods and companion hooks

Community mods can ship a runtime companion (for example an overlay/monitor program) that
runs alongside the game. `mabi-patcher` knows only the generic hook and integration
mechanism; every program name, environment variable and temp file pattern comes from the
mod's `.mod` file. No companion name is hardcoded by the launcher.

A mod that wants companion integration declares it under `[install]` and `[integration]`:

```toml
[meta]
name = "Example Companion"
version = "1.0.0"

[install]
working_dir_files = ["Companion.exe"]

[install.hooks]
before_launch = "Companion.exe --pid %PID%"

[integration]
profile_env = "COMPANION_PROFILE_NAME"
index_env = "COMPANION_CLIENT_INDEX"
pid_env = "COMPANION_CLIENT_PID"
launch_all_env = "COMPANION_LAUNCH_ALL"
ready_flag = "companion_ready_{pid}.flag"
ctx_file = "companion_ctx_{pid}.txt"
```

Place that `.mod` in the game's `mods` folder beside `Client.exe` (for the usual layout,
`appdata/mods`), so the launcher finds its `[integration]` names. How the launcher
applies it:

- **Install:** `working_dir_files` binaries are installed into the patcher's working
  directory, and the `[install.hooks]` entries become the configured launch hooks (a mod
  can also be installed from **Mods › Online (website)**).
- **Hook working directory:** a hook that names an `.exe` stored in the install root's
  `appdata/` folder runs from `appdata` so its relative `mods/`, log and temp files resolve
  beside the game; a hook installed directly in the install folder runs there.
- **Launch context:** `profile_env`, `index_env` and `pid_env` carry the profile name, the
  1-based launch slot and the client PID to the companion (the client itself gets a filtered
  environment). `launch_all_env` is set to `1` only while **Launch All** is starting the
  profiles and is cleared for a single launch, so the companion can tell the two modes apart
  (for example to tile the clients into screen quadrants during Launch All).
- **Ready wait:** during Launch All the GUI waits for the `ready_flag` of one client before
  starting the next profile, so two clients do not race the same login/session startup.
- **Cleanup:** before a launch the launcher removes stale companion executables declared in
  `working_dir_files` and stale `ready_flag` / `ctx_file` temp files, and leaves a live
  client's processes alone.
- **Placeholders:** `%PROFILE%` expands to the profile name. `%PID%` expands to the
  launched `Client.exe` PID in `after_launch` hooks and whenever a PID is set in the
  mod-declared `pid_env` or the generic `MABI_PATCHER_CLIENT_PID` variable.
  `after_launch` receives the PID both explicitly and through those environment variables;
  `before_launch` runs before the client starts.
- **Wine:** on Linux the hook program is resolved against the install folder and its
  `appdata/`, then run through the same Wine/Proton runner and prefix as the game (a bare
  `.exe` is prefixed with the runner; a bare `wine` word, `$MABI_WINE` /
  `${MABI_WINE:-wine}` or `$WINE` is replaced with the resolved runner including
  `run` for a Proton script). `MABI_WINE`, `WINE`, `WINEPREFIX` /
  `STEAM_COMPAT_*` are exported to the hook shell.
- **Stale-state cleanup:** before the pre-launch hook (and from the GUI "Clean up & release
  pipes" action) the launcher clears stale state when **no live `Client.exe`** owns the
  game folder. On Linux that stops leftover Wine processes, `BlackCipher64.aes`,
  `nexon_client.exe`, companion executables that installed mods declare, `mabi-patcher.exe`
  helpers and the matching `wineserver` (so a zombie BlackCipher entry is gone before the
  next launch), and sweeps stale session/started temp files plus the mod-declared
  `ready_flag` / `ctx_file` files in the native and Wine-prefix temp dirs. On Windows it
  stops the same stale `BlackCipher64.aes` / `nexon_client.exe` / declared companion
  processes. A live client (multiclient) skips cleanup. Installs without a declared mod
  never touch companion processes or temp files.
- **Protecting companion files:** add the companion binary and mod to the ignore list so
  game updates do not overwrite them (see the configuration example below).

---

## 4. `mabi-patcher` Configuration (`~/.config/mabi-patcher/config.json`)

Protect a companion and its mod from being overwritten by updates, and start the companion
before `Client.exe`:

```json
{
  "ignore": [
    "nps64.dat",
    "Companion.exe",
    "mods/Companion.mod"
  ],
  "hooks": {
    "before_launch": "Companion.exe --pid %PID%"
  }
}
```

Hooks can also be set with `mabi-patcher config hook before-launch '<command>'` (see
[CLI.md](CLI.md#config)). A plain launcher hook command on Linux may also be written with a
Wine runner directly, e.g. `wine /path/to/appdata/Companion.exe`; the launcher rewrites or
resolves it to the detected runner/prefix.

---

## 5. `mabi-patcher` Usage Instructions

### First-Time Login (GUI Browser Login)
Nexon's direct password API requires CAPTCHA (`code 20048`), so sign in once via the GUI:
1. Run the GUI:
   ```bash
   mabi-patcher
   ```
   (or start it from the desktop entry; the installer symlinks it into `~/.local/bin`.)
2. Click **Login** in the **Launcher** tab and complete the Nexon login + CAPTCHA in the popup window.
   - If no profile exists yet, `mabi-patcher` automatically creates a `"Nexon NA (Official)"` profile using the detected Mabinogi folder (or the current executable folder if none is found yet) and saves your session.
   - If `Client.exe` is not found in the target folder when launching, `mabi-patcher` prompts to create/download a new Mabinogi game folder there via the **Patcher** tab.

### Installing / Updating Mabinogi (CLI)
```bash
mabi-patcher update -g ~/.wine/drive_c/Nexon/Library/mabinogi -j 16
```
To repair or fetch a single file (e.g. restoring stock `nps64.dll`):
```bash
mabi-patcher update --only nps64.dll -g ~/.wine/drive_c/Nexon/Library/mabinogi
```

### Launching Mabinogi (CLI & GUI)
- **GUI**: Click **Launch** in the **Launcher** tab.
- **CLI**:
  ```bash
  mabi-patcher launch -c ~/.wine/drive_c/Nexon/Library/mabinogi/appdata
  ```
  Use `--no-wait` to return immediately after `Client.exe` spawns. On Linux, `mabi-patcher
  wine-info` prints the runner, prefix, helper and env file that a launch will use.

### Windows Notes
- On Windows, `mabi-patcher` runs natively without Wine, uses `detect::find_game_exe()` / Registry (falling back to the current folder if no Mabinogi install exists yet), and launches `Client.exe` directly with the `nxl3p` SDK pipe shim.
- Ensure `vcruntime140` / `msvcp140` (Visual C++ 2015–2022 x64 redistributable) is installed, and place any companion binary and its `mods/<Name>.mod` in `appdata\` with `"before_launch"` pointing to the companion executable.

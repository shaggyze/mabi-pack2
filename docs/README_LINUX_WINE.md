# Running Mabinogi + Auryn with `mabi-patcher` (Linux / Wine & Windows)

This guide documents how Mabinogi (`Client.exe` + NGS / `BlackCipher64.aes`) and `Auryn.exe` are configured, built, and launched via `mabi-patcher` (`mabi-pack2`) on Linux under Wine as well as on Windows.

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

From `/home/shaggy/mabi-pack2`:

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
   ln -sf /home/shaggy/mabi-pack2/target/release/mabi-patcher ~/.local/bin/mabi-patcher
   ln -sf /home/shaggy/mabi-pack2/target/release/mabi-patcher.exe ~/.local/bin/mabi-patcher.exe
   ```

---

## 3. Building & Staging `Auryn.exe`

From `/home/shaggy/auryn`:

```bash
bash build_linux.sh
cp -f build/mingw/Auryn.exe /home/shaggy/.wine/drive_c/Nexon/Library/mabinogi/appdata/Auryn.exe
```

Key Wine compatibility fixes applied in `auryn`:
- `build_linux.sh` links statically (`-static -static-libgcc -static-libstdc++`) so `Auryn.exe` and `auryn_payload.dll` have no `libgcc_s_seh-1.dll` / `libstdc++-6.dll` runtime dependencies under Wine.
- `PatchIatEntry` in `src/auryn_payload.cpp` validates `SizeOfImage` bounds and requires `OriginalFirstThunk != 0` so packed/bound IATs in `BlackCipher64.aes` don't dereference resolved Wine pointers as RVAs.
- `Log()` in `src/auryn.cpp` uses `%ls` in `wprintf`/`fwprintf` for mingw-w64 wide-string compatibility.

---

## 4. `mabi-patcher` Configuration (`~/.config/mabi-patcher/config.json`)

Protect `Auryn.exe` and `mods/Auryn.mod` from being overwritten by updates, and start `Auryn.exe` before `Client.exe`:

```json
{
  "ignore": [
    "nps64.dat",
    "Auryn.exe",
    "mods/Auryn.mod"
  ],
  "hooks": {
    "before_launch": "wine /home/shaggy/.wine/drive_c/Nexon/Library/mabinogi/appdata/Auryn.exe"
  }
}
```

---

## 5. `mabi-patcher` Usage Instructions

### First-Time Login (GUI Browser Login)
Nexon's direct password API requires CAPTCHA (`code 20048`), so sign in once via the GUI:
1. Run the GUI:
   ```bash
   /home/shaggy/mabi-pack2/gui/src-tauri/target/release/mabi-patcher
   ```
2. Click **Login** in the **Launcher** tab and complete the Nexon login + CAPTCHA in the popup window.
   - If no profile exists yet, `mabi-patcher` automatically creates a `"Nexon NA (Official)"` profile using the detected Mabinogi folder (or the current executable folder if none is found yet) and saves your session.
   - If `Client.exe` is not found in the target folder when launching, `mabi-patcher` prompts to create/download a new Mabinogi game folder there via the **Patcher** tab.

### Installing / Updating Mabinogi (CLI)
```bash
mabi-patcher update -g /home/shaggy/.wine/drive_c/Nexon/Library/mabinogi -j 16
```
To repair or fetch a single file (e.g. restoring stock `nps64.dll`):
```bash
mabi-patcher update --only nps64.dll -g /home/shaggy/.wine/drive_c/Nexon/Library/mabinogi
```

### Launching Mabinogi (CLI & GUI)
- **GUI**: Click **Launch** in the **Launcher** tab.
- **CLI**:
  ```bash
  mabi-patcher launch -c /home/shaggy/.wine/drive_c/Nexon/Library/mabinogi/appdata
  ```
  Use `--no-wait` to return immediately after `Client.exe` spawns.

### Windows Notes
- On Windows, `mabi-patcher` runs natively without Wine, uses `detect::find_game_exe()` / Registry (falling back to the current folder if no Mabinogi install exists yet), and launches `Client.exe` directly with the `nxl3p` SDK pipe shim.
- Ensure `vcruntime140` / `msvcp140` (Visual C++ 2015–2022 x64 redistributable) is installed, and place `Auryn.exe` + `mods/Auryn.mod` in `appdata\` with `"before_launch"` pointing to `Auryn.exe`.

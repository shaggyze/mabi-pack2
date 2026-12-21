# mabi-patcher

mabi-patcher is a toolkit for Mabinogi. It does two jobs:

- **Archive tool.** Opens, extracts, previews, edits and builds the game's `.it` and `.pack` archives.
- **Launcher.** Logs in to Nexon, patches and repairs the game, and starts it without the Nexon Launcher. It works on Windows and on Linux / Steam Deck (through Wine).

It comes as a desktop app (Windows and Linux) and a command-line program (Windows and Linux). The same program can also run a local REST API with a web UI, and a built-in MCP server for AI clients.

Detailed documentation is in [docs/](docs/README.md).

---

## Features

### Archives
- Extract, pack, list and convert `.it` archives and legacy `.pack` archives. The salt is found automatically from a built-in list, or you can pass your own.
- Batch-extract a whole folder of archives, merged or one folder per archive.
- "Full sequence" mode: merge every archive in a folder into one.
- Make a patch archive from the difference between two folders.
- Parallel processing throughout, using all CPU cores.
- Optional conversions on extract: DDS → PNG, `features.xml.compiled` → XML, PMG → OBJ. When packing, PNG can be turned back into DDS.
- Path safety: extraction never writes outside the output folder, and packing refuses entry names the game cannot load (over 260 characters, or with characters Windows does not allow).

### Preview
- Preview pane with Visual, Hex and Details tabs. It shows images (`.dds`, `.png`, `.jpg`, `.bmp`), text and XML, compiled XML, `.rgn`/`.area` region data, `.set` animation headers, and audio (`.wav`, `.mp3`, `.ogg`, `.nxa`).
- **3D viewer** for `.pmg` models, built on three.js:
  - It loads the model's DDS textures automatically from the open archives, or for a loose file from nearby folders.
  - Controls: rotate, wireframe, high quality and accurate DDS.
  - Export to GLB or OBJ, or save a PNG snapshot.
- 3D viewers for `.gm` navigation meshes and `.eff` effect placements.
- **Item lookup**: the 3D viewer lists the items that use a model, and a search box finds items by name or id in `itemdb.xml` and opens their models.
- **Region map and 3D world**: a `.rgn` or `.area` file opens as a 2D map of the region (areas, terrain height, props, events), with a 3D view of the terrain and nearby prop models.

### Mods
- **Mods tab** with two views:
  - **Local** lists the `.mod` files in the `mods` folder next to the program and applies any of them to an archive with one click.
  - **Online (website)** browses the mod catalogue on the project website. You can search, filter by category or "installed only", and install, reinstall or remove each mod as `.it` (newer) or `.pack` (older / private servers). Installed packages are saved to `mods\web\`.
- `.mod` files are plain TOML. A mod can replace files, delete files, patch bytes at offsets, and turn game features on or off. Create one with "New .mod Template" or `mabi-patcher mod template`. See [docs/GUI.md](docs/GUI.md#mods).
- Edit an archive from the List tab like a file manager: multi-select, drag files in from Explorer onto a folder, move rows by dragging, Delete and F2, merge another archive, extract a selection or drag it out to Explorer. A "file already exists" dialog lets you overwrite, rename or skip. You can save queued edits and apply them later.
- Features tab: search and edit an archive's `features.xml.compiled`, with readable names for known feature hashes.
- **Apply to Game** builds `package\uotiara_00001.it` from the loose uotiara files plus every installed mod. It runs after an install or removal, and at startup when a uotiara update replaced the archive.

### Browser
- **Browser tab** opens the [MabiPatcher website](https://shaggyze.website/mabipatcher/) inside the app: the mod catalog, XML Editor, Asset Preview, 3D Renderer and Database pages.
- Several tabs, back, forward, reload, home and an address bar. A website sign-in here also syncs your saved mod picks with the Mods tab.
- A Tampermonkey-compatible userscript runner. Scripts load from `userscripts\` beside the exe, and the Scripts panel imports a Tampermonkey backup `.zip` or a single `.user.js`.

### Patcher and launcher (Mabinogi NA)
- **Nexon login**:
  - email and password, with two-factor (email or authenticator) codes;
  - or a browser login, importing the session from the official launcher, or importing it from Firefox, Chrome, Edge or Brave.
  - Several accounts can be saved as profiles, each with its own device id, and expired sessions are refreshed automatically.
  - On Windows, session tokens are kept in the Windows Credential Manager, not in the profile file.
- **Patcher**:
  - Downloads updates from Nexon's CDN in parallel, checks every part by hash, can pause, and can resume after a cancel.
  - Modes: Update, Verify (repair: re-hash every file) and re-download everything.
  - Choose which files to update, or check and patch every Mabinogi install on the PC.
  - A saved ignore list protects your own files from being overwritten.
- **Launch** without the Nexon Launcher. Maintenance and region blocks are reported before the game starts.
- **Launch All**: starts every signed-in profile one at a time. A community mod can declare Launch All support and a `launch_all_env`; the launcher sets that variable during Launch All so the mod's overlay can tile the clients into screen quadrants.
- **Window memory**: remembers the main window position and size across restarts on Windows and Linux (stored in `config.json` with the other settings).
- **Four hooks**: commands that run before patch, after patch, before launch and after launch. The hooks and the ignore list are shared by the desktop app, the CLI and the REST API.
- **News**: the Nexon Mabinogi news feed on the Dashboard and in the CLI.
- **Private servers**: launch with a custom login IP and port.
- **Linux / Steam Deck**: the Linux build logs in and patches natively, and launches the game through Wine.

### Integration
- **REST API and web UI**: `mabi-patcher serve` serves the same interface in a browser. The desktop app can also run the API while it is open (Settings → Engine). See [docs/API.md](docs/API.md).
- **MCP server**: `mabi-patcher mcp` exposes the archive, mod, patcher and launcher tools to AI clients such as Claude Code. Session tokens are never shown to the model. See [docs/MCP.md](docs/MCP.md).
- Windows file associations for `.it`, `.pack`, `.dds`, `.pmg` and `.compiled`.
- Interface in **English, Traditional Chinese, Japanese and Korean**.
- **19 colour themes** (Sky, Mint, Peach, Rose, Gold, Sunset, Cream, Cyber, Matrix, Terminal Amber, Neon), most with light and dark variants.

---

## Screenshots

![List tab with the 3D preview](docs/screenshots/gui-list-tab-3d-preview.png)

### 3D preview

Models from the UoTiara mod pack, rendered by the GUI's preview. These models' textures aren't in the mod pack, so they show baked vertex lighting and colours; with a real client install the preview applies each model's DDS textures as well.

![Runda dungeon room](docs/screenshots/preview3d-runda-dungeon-room.png)
![Barri dungeon floor](docs/screenshots/preview3d-bangor-dungeon-room.png)
![Taillteann tree](docs/screenshots/preview3d-taillteann-tree.png)

### Browser tab

The MabiPatcher website open in the Browser tab.

![Mod catalog with a version picker per mod](docs/screenshots/browser-mods.png)
![Loading screen while a region scene loads](docs/screenshots/browser-loading-screen.png)
![XML Editor](docs/screenshots/browser-xml-editor.png)
![3D Renderer: Nao animation on a stage](docs/screenshots/browser-3d-renderer.png)
![Database: 42,212 item records with filters](docs/screenshots/browser-database.png)
![Asset Preview: Dunbarton scene with the prop editor and the city hall model](docs/screenshots/browser-asset-preview-cityhall.png)
![Asset Preview: scene music player and the bank model](docs/screenshots/browser-asset-preview-scene-sound.png)
- [Avon](https://shaggyze.website/files/avon-autowalk-new-route.gif), [Bangor](https://shaggyze.website/files/bangor-autowalk.gif), [Belvast](https://shaggyze.website/files/belvast-autowalk.gif), [Calida Exploration Camp](https://shaggyze.website/files/calida-autowalk.gif), [Cobh](https://shaggyze.website/files/cobh-autowalk.gif), [Cor](https://shaggyze.website/files/cor-autowalk.gif), [Dunbarton](https://shaggyze.website/files/dunbarton-autowalk-3acb6a66ab3d.gif), [Emain Macha](https://shaggyze.website/files/emain-macha-autowalk.gif), [Filia](https://shaggyze.website/files/filia-autowalk-4b614ea2c644.gif), [Port Ceann](https://shaggyze.website/files/port-ceann-autowalk.gif), [Qilla Base Camp](https://shaggyze.website/files/qilla-autowalk.gif), [Taillteann](https://shaggyze.website/files/taillteann-autowalk.gif), [Tara town](https://shaggyze.website/files/tara-autowalk.gif?v=aa28a9766276), [Tara castle grounds](https://shaggyze.website/files/tara-castle-grounds-autowalk.gif), [Tara castle interiors](https://shaggyze.website/files/tara-castle-interiors-autowalk.gif), [Tir Chonaill, terrain and dock](https://shaggyze.website/files/tir-chonaill-autowalk-bf060362e6af.gif), [Tir Chonaill, bridge and water](https://shaggyze.website/files/tir-chonaill-autowalk-bf060362e6af.gif), [Tir Chonaill, water and smoke](https://shaggyze.website/files/tir-chonaill-autowalk-bf060362e6af.gif), [Tir Chonaill, atmosphere](https://shaggyze.website/files/tir-chonaill-autowalk-bf060362e6af.gif), [Tir Chonaill chimney autoair](https://shaggyze.website/files/tir-chonaill-chimney-autoair.gif), [Vales town](https://shaggyze.website/files/vales-autowalk-bf95b09dfa1c.gif), [Vales Mana Tunnel](https://shaggyze.website/files/vales-mana-tunnel-loop.gif)
- [Nao healing animation](https://shaggyze.website/mabipatcher/recordings/496480a4111bb319a4a50507fb58c7c1/Nao_ani_healing-animation.gif)

## Install

Every download comes from the site folder: **<https://shaggyze.website/mabipatcher>**.

**Windows** (paste into cmd: portable per-user install under `%LOCALAPPDATA%\Programs\mabi-patcher`, Start Menu + Desktop shortcuts, no admin prompt):

```bat
curl.exe -L --create-dirs -o "%LOCALAPPDATA%\Programs\mabi-patcher\mabi-patcher.exe" https://shaggyze.website/mabipatcher/mabi-patcher.exe
start "" "%LOCALAPPDATA%\Programs\mabi-patcher\mabi-patcher.exe"
```

**Windows with Git Bash, and Linux/macOS**: one shell script does the same and adds the launcher:

```sh
curl -fsSL https://shaggyze.website/mabipatcher/install.sh | bash
```

The script is [`scripts/install.sh`](scripts/install.sh) and can be pasted straight into a shell too. Options are environment variables, so they survive the one-liner:

| variable | effect |
|---|---|
| `MABI_PATCHER_BASE_URL=<url>` | use another mirror of the site folder |
| `MABI_PATCHER_DIR=<folder>` | install folder |
| `MABI_PATCHER_BIN=<folder>` | Linux/macOS: where the launcher symlink goes (default `~/.local/bin`) |
| `MABI_PATCHER_NO_DESKTOP=1` | skip the desktop entry / shortcuts |
| `MABI_PATCHER_LAUNCH=1` | start the app after installing |

**Linux (Wine/Proton)**: the NSIS/MSI installers are Windows-only. On Linux the same script installs the native GUI, puts the Windows `mabi-patcher.exe` helper beside it, then detects or sets up a Wine/Proton runner:

- reuses an existing game install (any of the known install layouts) and its prefix when one is found (no second 16 GB copy);
- otherwise prefers an installed Proton (GE-Proton/custom, then Steam Proton), then system Wine, then downloads GE-Proton 11-17 into the install folder, or installs Wine with the package manager;
- initialises the prefix if needed and applies the Mabinogi DLL overrides (`vcruntime140`, `vcruntime140_1`, `msvcp140`, `concrt140`, `dbghelp` = `native,builtin`);
- writes `~/.config/mabi-patcher/wine.env` with the runner, prefix and default game folder, so the app launches the game without any environment variables (inspect with `mabi-patcher wine-info`).

Linux options in addition to the table above:

| variable | effect |
|---|---|
| `MABI_PATCHER_RUNNER` | `auto` (default), `proton` or `wine`: force Proton or system Wine |
| `MABI_PATCHER_PROTON_DIR=<dir>` | use this Proton/GE-Proton folder (contains `proton`) |
| `MABI_PATCHER_PROTON_URL=<url>` | download GE-Proton from this `.tar.gz` instead of GitHub |
| `MABI_PATCHER_WINE=<file>` | use this Wine binary |
| `MABI_PATCHER_PREFIX=<dir>` | Wine prefix to use/create |
| `MABI_PATCHER_COMPAT=<dir>` | Proton compat dir (prefix is `<dir>/pfx`) |
| `MABI_PATCHER_GAME_PATH=<dir>` | game appdata folder to record |
| `MABI_WINE_ENV_FILE=<file>` | where to write `wine.env` |
| `MABI_PATCHER_INSTALL_WINE` | `auto` (default), `0` or `1`: whether to install system Wine with the package manager |
| `MABI_PATCHER_SKIP_WINE_SETUP=1` | install the files only; skip runner/prefix setup |
| `MABI_PATCHER_FORCE_SETUP=1` | ignore an existing `wine.env` and detect/configure afresh |

When the matching `MABI_PATCHER_*` variable is unset, process-environment values act as explicit options, matching what the app prefers at launch: `WINEPREFIX`, `STEAM_COMPAT_DATA_PATH`, `MABI_GAME_PATH`, `MABI_WINE_EXE` (recorded in `wine.env`), `STEAM_COMPAT_CLIENT_INSTALL_PATH`, and `MABI_WINE`/`WINE` as the runner (`MABI_PATCHER_*` wins). `MABI_PATCHER_DIR` defaults to `${XDG_DATA_HOME:-$HOME/.local/share}/mabi-patcher`; profiles/config hints are read from both `$XDG_CONFIG_HOME` and `~/.config`. A `MABI_WINE` that is a `proton` script or a `proton-*` wrapper is treated as Proton; wrappers own their prefix, so the installer skips `wineboot`/overrides for them, and a game that only lives in a Proton `*/pfx` is never handed to system Wine as its prefix.

The first launch on a fresh Linux setup takes longer while the prefix is initialised; the installer does that ahead of time (a `proton-*` wrapper keeps its own prefix, which is initialised on its first launch). See [docs/README_LINUX_WINE.md](docs/README_LINUX_WINE.md#installing-on-linux) for what the installer does step by step.

Community mods (including companion programs that run alongside the game) are installed from inside the app under **Mods › Online (website)**, or as a `.mod` package in the `mods` folder next to the program. See [docs/GUI.md](docs/GUI.md#mods).

## Download and build

Each [release](https://github.com/shaggyze/mabi-pack2/releases/latest) carries `mabi-patcher.exe` (portable desktop app and CLI), the NSIS and MSI installers and `mabi-pack2_batches.zip`, plus the Linux builds: `mabi-patcher-gui-linux-x86_64` (native desktop app), `mabi-patcher-linux-x86_64` (CLI) and `install.sh` (one-line Linux installer). The newest assets are always at `https://github.com/shaggyze/mabi-pack2/releases/latest/download/<name>`.

The desktop app checks for a newer release at startup and shows it in the log and in Settings › Engine. **Update to X** there downloads the new exe, checks that it runs and reports the expected version, replaces the running exe and restarts. **Install mabi-patcher updates automatically** does this at startup without a click. Both settings can be turned off. Replacing an exe under `Program Files` needs the app to run as administrator; otherwise use the installer.

Startup runs these steps in order, each behind its own setting:

1. mabi-patcher self-update (Settings › Engine). An installed update restarts the app, and the new exe runs the steps again.
2. **Update website mods at startup** reinstalls each mod in `mods/web/` whose catalog version changed. `mods/web/versions.json` records the version installed. A mod installed before this setting existed has no recorded version and is reinstalled once.
3. Game files: **Check for game updates on start** and **Auto-update on launch** (Settings › Patcher). Current files skip the patch.
4. **Launch the game after the startup updates** launches with the active profile. It skips the launch when the game files are still out of date. The `after_launch` hook starts other programs after the game.

CI builds the Linux CLI (`CLI build` workflow) and the Linux binaries attached to every release (`Release` workflow).

### Windows (desktop app + CLI)

Requirements:
- [Rust](https://rustup.rs/), stable;
- Node.js and npm;
- the [Tauri 2 prerequisites](https://tauri.app/start/prerequisites/), including the MSVC build tools;
- the Microsoft WebView2 runtime (the app offers to install it if it is missing).

```bat
git clone https://github.com/shaggyze/mabi-pack2.git
cd mabi-pack2
build.bat
```

`build.bat` installs the frontend packages, runs `npm run tauri build` (MSVC on Windows) and copies `mabi-patcher.exe` to the repository root:

- `mabi-patcher.exe`: the desktop app. Run it with a command to use it as a CLI.
- `gui\src-tauri\target\release\release\mabi-patcher-setup.exe` (NSIS) and `gui\src-tauri\target\release\release\mabi-patcher-setup.msi` (MSI): the installers. Tauri writes them under `gui\src-tauri\target\release\bundle\{nsis,msi}`; `gui\rename-bundles.mjs` (the npm `posttauri` hook) renames them into that `release\release` folder. They register the file associations.

The GNU/mingw Windows target is not used for the GUI or installers - it is only needed for the optional `build-mingw.sh` CLI cross-compile (see [docs/BUILD_TARGETS.md](docs/BUILD_TARGETS.md)).

`build-all.bat` does the same after a full clean.

To build only the CLI:

```bat
cargo build --release --bin mabi-patcher
```

The result is `target\release\mabi-patcher.exe`.

### Linux / Steam Deck

The easiest path is [`scripts/install.sh`](scripts/install.sh) (see [Install](#install)): it installs the native GUI and the Windows helper, then detects or sets up Wine/Proton and the prefix. To build from source instead:

Requirements: Rust (stable), a C compiler (`build-essential` or your distribution's equivalent) and for the GUI the Tauri 2 packages listed in [docs/README_LINUX_WINE.md](docs/README_LINUX_WINE.md#1-prerequisites-linux--wine).

```sh
git clone https://github.com/shaggyze/mabi-pack2.git
cd mabi-pack2
./build-linux.sh        # → release/mabi-patcher-linux-x86_64 + release/mabi-patcher-gui-linux-x86_64
./build-wine.sh         # → release/mabi-patcher-win-x86_64.exe (the helper; cross-compiles with cargo-xwin)
```

To launch the game on Linux, you also need the **Windows** `mabi-patcher.exe` next to the Linux binary (or set `MABI_WINE_EXE`), plus Wine or Proton. The game's sign-in pieces have to run inside the Wine prefix. `mabi-patcher wine-info` shows what the launcher detected; see [docs/LAUNCH.md](docs/LAUNCH.md#linux-steam-deck-and-wine).

More detail (build scripts, pre-commit checks, tests, CI) is in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

---

## Quick start: desktop app

1. Run `mabi-patcher.exe`. You can also drop an archive on it, or double-click a registered `.it`/`.pack` file.
2. The tabs, top to bottom:

| Tab | Use it to |
|---|---|
| **Dashboard** | Watch CPU, RAM, disk and network, patch progress, Mabinogi news and recent activity. |
| **Extract** | Extract an archive (salt detected automatically). |
| **Pack** | Build a `.it` or `.pack` from a folder. |
| **List** | Browse an archive as a tree, preview entries, extract or edit them (drag and drop, move, rename, delete, merge). |
| **Differ** | Build a patch archive from two folders. |
| **Jobs** | Queue extract, pack, diff, merge and apply-mod jobs and run them all. |
| **Mods** | Apply local `.mod` files, or browse and install mods from the website. |
| **Patcher** | Check, patch, verify or repair the game; choose files, check all installs, pause and resume. |
| **Features** | Edit `features.xml.compiled`. |
| **Browser** | Open the MabiPatcher website and other pages in tabs, and run Tampermonkey-style userscripts. |
| **Launcher** | Log in (or import a login from your browser), manage profiles, choose the game folder, launch. |
| **Settings** | Language, theme, file associations, portable mode, the in-app REST API, minimize to tray, patcher ignore list, hooks, launch mode and (under Advanced) the Nexon product id. |

Full tour: [docs/GUI.md](docs/GUI.md).

---

## Quick start: command line

The CLI is `mabi-patcher` (Linux) or `mabi-patcher.exe` (Windows). Add `-v`, `-vv` or `-vvv` for more logging. Full reference: [docs/CLI.md](docs/CLI.md).

### Archives

```sh
mabi-patcher extract -i data_00.it -o ./out              # salt found automatically
mabi-patcher extract -i data_00.it -o ./out -f '\.xml$'  # only XML files (regex)
mabi-patcher list    -i data_00.it
mabi-patcher pack    -i ./out -o mymod.it -k '<salt>' --wrap-data
mabi-patcher convert -i old.pack -o new.it
mabi-patcher mod template > mymod.mod
```

### Packing `.it` archives

`pack` creates a modern `.it` archive unless the output ends in `.pack`.
For `.it`, these are all packing arguments:

| Argument | Meaning |
|---|---|
| `-i`, `--input FOLDER` | Required source folder. |
| `-o`, `--output PATH` | Required output archive path. |
| `-k`, `--key SALT` | Header salt; also used for the entries table unless `--entries-key` is set. Required unless `--template` is used. |
| `--entries-key SALT` | Optional separate salt for the entries table. Conflicts with `--template`. |
| `--template ORIGINAL.IT` | Read metadata, salts, cipher, IV, version, path style and per-file settings from an existing archive. Cannot be combined with `--entries-key` or `--encrypt-files`. |
| `--encrypt-files` | Encrypt payloads as well as metadata. Off by default; conflicts with `--template`. |
| `--confirm-native-name` | Confirm output named `data_#####.it`; these names can conflict with game updates or load order. |
| `--iv 0\|1` | Initial vector; default `0`. Template settings override it. |
| `-f`, `--compress-format EXTENSION` | Add a compressed filename suffix. Repeatable. Default compressed suffixes: `.txt`, `.xml`, `.dds`, `.pmg`, `.set`, `.raw`. Matching ignores case. |
| `--wrap-data` | Prefix source entries with `data\`. Use when source folder is not already rooted under `data`. |

The `.it` output basename must start with a lowercase ASCII letter, contain
only ASCII letters, digits, `_` or `-`, use a lowercase `.it` extension, and
sort after `data` (case-insensitive). All packed entries must be under `data`
and at least one file must be present there. Entry paths also must be safe
relative paths accepted by the game, and must not exceed 260 characters.

```sh
# Valid: source contains data/ and uses one salt for both metadata tables
mabi-patcher pack -i ./source -o ./mymod.it -k '<header-salt>'

# Valid: separate metadata salts, encrypted payloads, extra compressed suffix
mabi-patcher pack -i ./source -o ./mymod.it -k '<header-salt>' \
  --entries-key '<entries-salt>' --encrypt-files -f .lua

# Valid: clone packing settings from a read-only original archive
mabi-patcher pack -i ./source -o ./mymod.it --template ./original.it

# Valid: add data/ to entries from a source without that folder
mabi-patcher pack -i ./loose-files -o ./mymod.it -k '<header-salt>' --wrap-data

# Invalid: neither a salt nor a template was given
mabi-patcher pack -i ./source -o ./mymod.it

# Invalid: template conflicts with manual payload encryption
mabi-patcher pack -i ./source -o ./mymod.it --template ./original.it --encrypt-files

# Invalid: native archive name needs explicit confirmation
mabi-patcher pack -i ./source -o ./data_00001.it -k '<header-salt>'
```

See the [CLI reference](docs/CLI.md#pack) for all commands and flags.

### Windows packing helper

[`mabi-pack2_batches.zip`](mabi-pack2_batches.zip) in the repository root
holds `mabi-patcher.exe`, `salts.txt` and the helper scripts:
`pack-data.bat`, `MabiPack-data.bat`, the `MabiExtract*.bat` scripts and
`Download_latest_mabi-patcher.bat`. The same zip is attached to each release.

`pack-data.bat` was written by [Root50199](https://github.com/Root50199)
([#3](https://github.com/shaggyze/mabi-pack2/pull/3)). Unzip the bundle, or put
`pack-data.bat` beside `mabi-patcher.exe` 2.0.7 or newer. Create a `data`
folder there with the files to pack, run `pack-data.bat` and enter an archive
name such as `mymod`.

The helper looks for the newest `data_#####.it` template in the standard
Nexon package folder. If none is found, enter your package folder or an
original `.it` file, or leave the prompt blank to use the helper's manual
header and entries salts with payload encryption. Existing output files
are not overwritten. Packing errors appear in the console or the daily log under `Logs/mabi-patcher/mp_<YYYY-MM-DD>.txt`.

### Log in, patch and launch

```sh
# Log in once. The password is read from MABI_PASSWORD so it stays out of your shell history.
export MABI_PASSWORD='<your password>'
mabi-patcher login -u you@example.com --profile Main -c "C:\Nexon\Library\mabinogi"

# If Nexon asks for a two-factor code, login prints the command to finish:
mabi-patcher login-otp -u you@example.com --mfa-key <KEY> --otp <CODE>

mabi-patcher check-update        # exit code 2 = an update is available
mabi-patcher update              # --verify to repair, --force-all to re-download, -j N workers
mabi-patcher launch --no-wait

# Or take the login from a browser you are already logged in with:
mabi-patcher import-cookies --profile Main
```

### Choose files, several installs, news

```sh
mabi-patcher update --scan-only                 # list what needs updating
mabi-patcher update --only '<path from the scan>'  # patch only these paths (or --select list.txt)
mabi-patcher check-update --all-folders         # every Mabinogi install found on this system
mabi-patcher update --folder 'D:\Mabinogi' --folder 'E:\Mabinogi'
mabi-patcher news
```

### Ignore list and hooks

```sh
mabi-patcher config ignore add 'mods/*'
mabi-patcher config hook before-patch  'backup.bat'
mabi-patcher config hook after-patch   'echo patched'
mabi-patcher config hook before-launch 'echo starting %PROFILE%'
mabi-patcher config hook after-launch  'start-overlay.bat'
mabi-patcher config show
```

### Linux / Steam Deck

```sh
mabi-patcher wine-info                              # show detected runner, prefix and helper
mabi-patcher update -g "$HOME/.wine/drive_c/Nexon/Library/mabinogi"
mabi-patcher launch -c "$HOME/.wine/drive_c/Nexon/Library/mabinogi" --no-wait
```

On Linux `launch` finds the Wine/Proton runner, prefix and Windows helper from the environment, the installer's `wine.env`, or auto-detection (see [docs/LAUNCH.md](docs/LAUNCH.md#linux-steam-deck-and-wine)). Explicit overrides still work:

```sh
export WINEPREFIX="$HOME/Games/mabinogi"
export MABI_WINE=wine64          # optional: Wine binary/wrapper or a Proton proton script
mabi-patcher launch -c "$WINEPREFIX/drive_c/Nexon/Library/mabinogi" --no-wait
```

### REST API and web UI

```sh
cd gui && npm install && npm run build && cd ..   # builds the web UI into gui/dist
mabi-patcher serve                               # http://127.0.0.1:7331/
```

The server listens on loopback only by default. Binding to another address (`--host 0.0.0.0`) requires `MABI_API_TOKEN`, which clients then send as a bearer token. In an interactive terminal, `serve` stops when you press Enter; otherwise it runs until the process is stopped. The desktop exe takes the same command (`mabi-patcher.exe serve`). See [docs/API.md](docs/API.md).

### MCP server

```sh
claude mcp add mabi-patcher -- /path/to/mabi-patcher mcp
```

Any MCP client works: run the binary with the single argument `mcp`. See [docs/MCP.md](docs/MCP.md).

### Docker

`docker compose up` builds an image that runs `mabi-patcher serve` with the web UI on port 7331. Set `MABI_API_TOKEN` first (in a `.env` file or the environment): the container listens on `0.0.0.0`, and the server refuses non-local requests without a token. Mount your archives at `/data/archives` and your mods at `/data/mods` (see `docker-compose.yml`).

---

## Documentation

| Document | Contents |
|---|---|
| [docs/CLI.md](docs/CLI.md) | Every command and flag. |
| [docs/GUI.md](docs/GUI.md) | The desktop app, preview, 3D viewer and mods. |
| [docs/API.md](docs/API.md) | REST API routes and the web UI. |
| [docs/MCP.md](docs/MCP.md) | The built-in MCP server and its tools. |
| [docs/NEXON_AUTH.md](docs/NEXON_AUTH.md) | How the Nexon login works. |
| [docs/SESSION.md](docs/SESSION.md) | Profiles, sessions and settings files. |
| [docs/NXL_PATCHER.md](docs/NXL_PATCHER.md) | The patcher. |
| [docs/LAUNCH.md](docs/LAUNCH.md) | Launching on Windows and under Wine. |
| [docs/README_LINUX_WINE.md](docs/README_LINUX_WINE.md) | Installing, building and running on Linux with Wine/Proton. |
| [docs/PACK_FORMAT.md](docs/PACK_FORMAT.md) | The `.it` and `.pack` formats. |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Building, testing, CI and known issues. |

---

## Credits
- Based on original utilities by regomne.
- Launcher and patcher ported from [Rua](https://github.com/riistar/Rua). Big thanks to Rii (riistar) for Rua and for working out the Nexon launcher, auth and patcher flows it is built on.
- Enhanced and maintained by ShaggyZE.

## License

MIT. See [LICENSE-MIT](LICENSE-MIT).

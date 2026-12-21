# Launching the Game

How mabi-patcher starts Mabinogi NA without the Nexon Launcher. Everything
needed is built into the executable.

Sources: `src/launcher/launch.rs`, `nxl3p-shim/src/lib.rs`, `build.rs`,
`src/launcher/cli.rs`, `gui/src-tauri/src/lib.rs` (`launcher_launch`).

---

## Why a stub and a shim are needed

`Client.exe` does not take its login ticket only from the command line. Its
`nexon_api_x64.dll` looks for a running `nexon_client.exe`, loads
`<that folder>\bin\nexon_x64.dll` and asks it for the ticket. It also talks
to the Nexon SDK over a named pipe. mabi-patcher provides all three:

| Piece | What it is |
|---|---|
| `nexon_client.exe` | A copy of the running mabi-patcher exe, started with `--nxl3p-stub --exit-event <name> --parent-pid <pid>`. It does nothing but wait. |
| `bin\nexon_x64.dll` | The nxl3p shim (`nxl3p-shim/`), embedded in the Windows exe at build time. |
| Pipe `\\.\pipe\{79d303ac-af79-46c3-9ae0-6cd4ff4805ad}` | Answers the SDK's requests. |

---

## Launch steps (Windows)

`launch_official_with(session, client_exe, wait, on_started)`:

1. **Check** that `Client.exe` exists and is signed by Nexon
   (`signature::verify_nexon_client`): WinVerifyTrust with revocation checked
   across the whole chain, and the signer's organization must contain
   `NEXON`. The file stays open with read-only sharing until the game has
   started, so it cannot be swapped after the check.
2. **Passport.** `auth::prepare_launch` runs account → access → playable →
   passport, refreshing once on a 401 (see
   [NEXON_AUTH.md](NEXON_AUTH.md#launch-chain)). Maintenance and region
   blocks stop the launch here with a clear message.
3. **Launch config.** `GET /game-build/v1/configuration/games/10200` (the
   product id; see [NEXON_AUTH.md](NEXON_AUTH.md))
   (Bearer `AToken`, refresh on 401) returns `parameter` (argument list),
   `executablePath` and `patch`. Every `${passport}` in the arguments is
   replaced with the passport; if no argument starts with `/P:`,
   `/P:<passport>` is added.
4. **Deploy** to `%LOCALAPPDATA%\mabi-patcher\nxl3p\`:
   - `nexon_client.exe`: copied from the current exe when its size differs or
     it is older;
   - `bin\nexon_x64.dll`: written from the embedded shim when its bytes differ.
   If the build has no embedded shim (empty), the launch fails with
   `This build has no embedded nxl3p shim — rebuild for Windows.`
5. **Clean-up of old files.** The shim log in `%TEMP%` is trimmed (see
   below). A `%TEMP%\mabi-patcher-nxl3p-ticket.txt` left by an older build
   (which handed the ticket over in that file) is deleted.
6. **Ticket mapping.** A security descriptor is built that grants access
   only to the current user and SYSTEM (`D:P(A;;GA;;;SY)(A;;GA;;;<user SID>)`).
   With it, a 4 KiB named file mapping `Local\mabi-patcher.ticket.{GUID}`
   (a new random GUID per launch) is created and filled with
   `"MPT1"`, the UTF-8 length (u32 LE) and the passport. An existing object of
   that name fails the launch instead of being reused. Nothing is written to
   disk. The shim-ready event `<mapping name>.ready` is created the same way.
7. **Stub.** A per-launch exit event `Local\mabi-patcher.stub.{GUID}` (same
   descriptor), then the stub is started with no window and no inherited
   standard streams:
   `nexon_client.exe --nxl3p-stub --exit-event <event> --parent-pid <launcher pid>`.
   After 300 ms the launch fails if the stub already exited.
8. **Client.exe** is created **suspended** with `CreateProcessW`, in its own
   folder, with `MABI_PATCHER_TICKET_MAP=<mapping name>` added to its
   environment. Arguments with spaces are quoted. While it is suspended the
   pipe server (below) is bound to its process, then its main thread is
   resumed. If `CreateProcessW` fails with `ERROR_ELEVATION_REQUIRED` (a
   client manifest with `requireAdministrator`/`highestAvailable`), the client
   is started with `ShellExecuteEx` instead, which shows the UAC prompt and
   still returns the process handle (so the PID is known). An elevated
   process does not inherit the environment, so in this path
   `--mabi-map <mapping name>` is appended to the arguments as well; the game
   ignores the unknown argument and the shim reads it (this fixes "Failed to
   Init NXALauncher" on elevated starts). `on_started(pid)` is called at once;
   the CLI fires the `after-launch` hook here.
9. **Wait for the shim**, even without `wait`: until the shim sets
   `<mapping name>.ready`, the game exits, or 15 minutes pass. The game asks
   for the ticket only when its NXA init runs, which can take 90 s or more on a
   slow start; a 60 s limit used to close the ticket first ("Failed to Init
   NXALauncher"). The log records how long the shim took. After the signal it
   waits another 3 s so the SDK can finish its pipe requests. Then the
   mapping is zeroed, unmapped and closed (the shim has already zeroed it
   after reading), the pipe server is stopped and the launch lock released.
   On any failure before this point the mapping is wiped the same way and
   the stub is told to exit.
10. **Clean-up thread.** When `Client.exe` exits: set the stub's exit event,
    then kill and reap the stub. With `wait` (the CLI default) the command
    blocks until this is done; with `--no-wait` it returns now.

Launches are serialized by the session-local mutex `Local\mabi-patcher.launch`
(held from step 4 to the end of step 9), because the SDK pipe has a fixed
name. All other kernel objects are per launch. Their names never contain the
ticket, and the ticket, passport and tokens are never logged.

The stub itself (`run_stub_if_requested`, called first in `main` of both
executables) accepts exactly `--exit-event <Local\mabi-patcher.stub.{GUID}>
--parent-pid <pid>`; the PID may not be 0 or the stub's own. Anything else,
an event that does not exist or a parent that is not running makes it exit
with code 2. Otherwise it waits until the event is set (the game exited) or the
launcher process exits, with no time limit, since the game may look for
`nexon_client.exe` late in its start-up.

---

## The nxl3p shim

`nxl3p-shim` is a small Windows DLL (`cdylib`) that replaces the official
launcher's `nexon_x64.dll`.

Exports:

| Export | Behaviour |
|---|---|
| `GetDLLInterface()` | Returns NULL, so the caller falls back to the v1 path below. |
| `nxapi_get_func_addr(code)` | Returns a function pointer for each code. |

| Code | Function | Behaviour |
|---|---|---|
| `0xBEEF0001` | `init(param)` | Finds the mapping name in `MABI_PATCHER_TICKET_MAP` (then clears that variable) or, failing that, in `--mabi-map <name>` on the process command line; only `Local\mabi-patcher.ticket.{GUID}` names are accepted. Opens the mapping, copies the ticket, **zeroes the mapping**, stores the ticket and sets `<name>.ready`. A `param` of 0 or above `0xFFFF` means product `10200`. Returns 0, or `-1` when no ticket could be read (a repeated call keeps an already loaded ticket). |
| `0xBEEF0002` | `close()` | Zeroes and clears the stored ticket. |
| `0xBEEF0003` | `getProductId(buf, size)` | Writes the product id as a wide string. |
| `0xBEEF0004` | `getProductTicket(buf, size)` | Writes the ticket as a wide string; returns `-2` if no ticket was loaded. |
| other | — | Writes an empty string. |

Buffers are WCHAR, NUL-terminated and truncated to fit; a null buffer or
zero size returns `-1`.

The shim logs each call (never the ticket itself) to
`%TEMP%\mabi-patcher-nxl3p-shim.log`. At each launch, once that file is
over 1 MiB, the launcher keeps only its last 256 KiB (from a line start).

Build: `build.rs` runs a nested `cargo build --release --target <target>` in
`nxl3p-shim/` with a separate target folder and the parent's `RUSTFLAGS`
removed, then exposes the DLL path as `NXL3P_SHIM_DLL` for
`include_bytes!`. Set `NXL3P_SHIM_PREBUILT=<path to dll>` to skip the nested
build. For non-Windows targets an empty file is embedded. The shim links the
C runtime statically on `x86_64-pc-windows-msvc`
(`nxl3p-shim/.cargo/config.toml`) so it has no `vcruntime` dependency inside
the game.

---

## The SDK pipe

The pipe is created once per launch, before `Client.exe` runs, with
`FILE_FLAG_FIRST_PIPE_INSTANCE` (if any other program, such as the Nexon
Launcher, already owns the name, the launch fails instead of sharing it),
`PIPE_REJECT_REMOTE_CLIENTS`, one instance, overlapped I/O and the
user-only security descriptor. Each client is checked with
`GetNamedPipeClientProcessId`: only the launched game's PID is served (checked
again before each answer); any other client is disconnected and logged. A
connect, read or write waits at most 30 s, and the server stops when it is
told to or the game exits.

Each frame is a little-endian `i32` length followed by UTF-8 JSON. Frames
larger than 64 KiB, or with a non-positive length, end the connection.
Only the request `type` is logged.
`pipe_response` answers by request `type`:

| `type` | Response `res` |
|---|---|
| `getProductTicket` | `{ productId, ticket }` |
| `getSDKConfiguration` | `{ ccuServerName: "ccu-edge.nexon.io", ccuServerPort: 8913, hashedUserNo, productId }` |
| `productActive`, `getClientToken` | none (`code: 0`) |
| `productClosed` | none; closes the connection |
| anything else | `code: -30000005` |

Every response has `code` and `reqType`, plus the request's `id` when one was
sent. The default product id is `10200`.

---

## Linux, Steam Deck and Wine

The Linux build logs in and patches natively, but the stub, shim and pipe
must live inside the game's Wine prefix. So on non-Windows systems
`launch` hands off to the Windows build running under Wine (`mod wine` in
`launch.rs`):

**Install first.** `scripts/install.sh` sets up the native Linux GUI, the
Windows helper `mabi-patcher.exe` beside it, a Wine/Proton runner (downloading a
GE-Proton build if needed), a prefix with the Mabinogi DLL overrides, and a
`wine.env` file the app reads automatically. After that, no environment
variables are needed; just pick the game folder the installer prints and launch.
See [README_LINUX_WINE.md](README_LINUX_WINE.md#installing-on-linux).

The launch step resolves the hand-off pieces in this order (see
`src/launcher/wine_env.rs`; inspect the result with `mabi-patcher wine-info`):

1. **Windows helper:** `MABI_WINE_EXE`, else `mabi-patcher.exe` next to the
   Linux binary, else the mabi-patcher install folder. If missing, the error
   says where it looked and how to install it.
2. **Runner and prefix:** process environment (`MABI_WINE` / `WINE`,
   `MABI_WINE_KIND`, `WINEPREFIX`, `STEAM_COMPAT_DATA_PATH`,
   `STEAM_COMPAT_CLIENT_INSTALL_PATH`), else the installer's
   `~/.config/mabi-patcher/wine.env` (override `MABI_WINE_ENV_FILE`), else
   auto-detection:
   - the game already inside a Proton prefix (`.../pfx/drive_c/...`) and a
     Proton install exists → that Proton;
   - otherwise system `wine` / `wine64` and the prefix containing
     `Client.exe` (or `~/.wine`);
   - otherwise the best Proton install (GE-Proton/custom before stock Steam
     Proton) with a dedicated compat dir
     (`~/.local/share/mabi-patcher/proton-compat`).

   When an explicit runner is set in the environment (`MABI_WINE`/`WINE`), the
   runner-related keys from `wine.env` (`MABI_WINE_KIND`, `WINEPREFIX`,
   `STEAM_COMPAT_DATA_PATH`, `STEAM_COMPAT_CLIENT_INSTALL_PATH`) are ignored,
   so a stale file cannot change its kind or prefix; `MABI_WINE_EXE` and
   `MABI_GAME_PATH` still fall back to `wine.env` when unset. A leftover
   `WINE=1` that is not executable is ignored rather than treated as a runner.
   A game living in a Proton `*/pfx` is never given to system Wine with that
   `pfx` as `WINEPREFIX`: if no Proton runner exists, Wine uses a normal prefix
   and reaches the game through its `Z:` path.
3. **Prefix prep:** if the selected prefix is not initialized yet, `launch`
   runs `wineboot --init` (Wine) or `proton run cmd /c exit` (Proton) and
   applies the DLL overrides Mabinogi needs
   (`vcruntime140`, `vcruntime140_1`, `msvcp140`, `concrt140`, `dbghelp` =
   `native,builtin`). An already-prepared prefix is left alone. Wrappers such as
   `proton-wine` own their own prefix setup.
4. Write the session to a new private temp file
   (`mabi-session-<pid>-<nanos>.json`, created exclusively with mode `0600`).
5. Run the helper:

   ```
   <wine> mabi-patcher.exe launch --session-file <file> --client <Client.exe>
   <proton> run mabi-patcher.exe launch --session-file <file> --client <Client.exe>
   ```

   `--no-wait` is never passed to the helper: it stays resident for the whole
   session so its Nexon SDK pipe server keeps serving the game, and the Linux
   side returns as soon as the started marker appears (or waits for the game
   with `--wait`). If the helper exits 0 without ever reporting a started
   client (for example an older helper under Proton where stdout is swallowed),
   the launch is reported as an error instead of a success with pid 0. Both paths are converted with `winepath -w` when the
   runner has a sibling `winepath`; otherwise the plain `Z:\...` mapping is
   used so a different Wine build is never started against the prefix.
6. The Windows side launches as above, writes the possibly refreshed session
   back to the file, and writes one line once `Client.exe` has started:

   ```
   MABI_LAUNCH_STARTED pid=<n> patch=<0|1> args=<n>
   ```

   The Linux side reads the marker file named by `MABI_PATCHER_STARTED_FILE`
   (its stdout is not reliable under Proton, so the file is preferred); the
   printed `MABI_LAUNCH_STARTED` line is also accepted as a fallback, so older
   helpers that do not know the env var still work. On the marker it merges the
   session back, fires `on_started` (the `after-launch` hook) and keeps the
   helper alive in the background.
7. When the helper/game exits, the session is merged back once more and the temp
   file is deleted. A non-zero exit becomes `Wine launch failed (...)`. The CLI
   then saves the session to the profile.

Hooks (`before-launch`, `after-launch`, patch hooks) run through the same
runner and prefix: a bare `wine` word, `$MABI_WINE` / `${MABI_WINE:-wine}` /
`$WINE`, or a bare `.exe` first token is rewritten to the resolved runner
(including `run` for a Proton `proton` script), and `MABI_WINE`, `WINEPREFIX` /
`STEAM_COMPAT_DATA_PATH` are exported to the hook shell.

```sh
mabi-patcher wine-info                          # what will launch use?
mabi-patcher wine-info --json -c ~/.wine/drive_c/Nexon/Library/mabinogi/appdata
mabi-patcher launch -c "$HOME/.wine/drive_c/Nexon/Library/mabinogi" --no-wait
```

Explicit overrides still work (and win over `wine.env` and auto-detection):

```sh
export MABI_WINE="$HOME/.local/bin/proton-wine"   # wrapper or wine binary / proton script
export WINEPREFIX="$HOME/.wine"                   # Wine only; Proton uses STEAM_COMPAT_DATA_PATH
mabi-patcher launch -c "$WINEPREFIX/drive_c/Nexon/Library/mabinogi" --no-wait
```

Build the Linux binary with `./build-linux.sh` (see [DEVELOPMENT.md](DEVELOPMENT.md)).

---

## GUI launch modes

`launcher_launch` in the GUI has three modes:

| Mode | When | What happens |
|---|---|---|
| Private server | `login_ip` is set | Starts `Client.exe` with `/login <ip>:<port>` (port default 11000) and `/P:0`, no Nexon login. A "launch command override" may replace the command (see below). Off Windows, `Client.exe` runs through the Wine runner. |
| Nexon Launcher | `use_nexon_launcher` | Starts `NexonLauncher.exe --game=<product id>` from `%LOCALAPPDATA%\Programs\Nexon\Nexon Launcher\` or `C:\Program Files (x86)\Nexon\Nexon Launcher\`. |
| Official (default) | otherwise | Needs a session; runs `launch_official` without waiting, with the selected profile's device id. If the session has expired and cannot be refreshed, the GUI asks whether to log in again instead of only showing an error. |

**Launch command override.** The command is split into arguments first
(`launch::split_command_line`): double quotes group words, `""` is an empty
argument and `\"` inside quotes is a literal quote. Then `{client_dir}`,
`{exe}`, `{passport}` and `{args}` are filled in inside each argument, so a
path with spaces stays one argument. An argument that is exactly `{args}`
becomes the separate launch arguments. Example:
`"C:\Program Files\Tool\run.exe" "{exe}" {args}`.

The GUI starts its `before_launch` / `after_launch` hooks in the background
(like the CLI hooks, it does not wait for them, so a resident companion monitor
starts while `Client.exe` launches; start failures are logged rather than
aborting the launch). Its before/after-patch hooks run to completion. The GUI
expects `Client.exe` directly inside the chosen folder.

---

## Hooks

Hooks are set with `mabi-patcher config hook` (see [CLI.md](CLI.md#config)).
`before-launch` runs before the login chain; `after-launch` runs as soon as
`Client.exe` has started. Launch hooks in both the CLI and the GUI (and the CLI
patch hooks) are started in the background: they do not block, and expand
`%PROFILE%`. `after-launch` also expands `%PID%`; the PID comes from the explicit
launch result, else the env var a mod declares as `[integration] pid_env` (set
for the hook), else the generic `MABI_PATCHER_CLIENT_PID` fallback. Hooks run in
the install folder, or in `appdata/` when the hook program is an executable
installed there. A hook that cannot start is logged.

A mod's `[integration]` block can also declare `launch_all_env`. The GUI sets
that variable to `1` for each launch made by **Launch All** and removes it for a
single launch (the variable is cleared again when the launch returns). Mods can
use it to switch on multi-client window tiling only during Launch All.

Before the pre-launch hook, stale state is cleaned when no live `Client.exe` owns
the game folder: leftover Wine processes/`wineserver` on Linux and stale
`BlackCipher64.aes`, `nexon_client.exe` and companion executables on both
platforms. Companion executable names and `ready_flag`/`ctx_file` temp patterns
come from the installed mods' `[install]`/`[integration]` blocks, so nothing is
hardcoded and an install without such a mod is left alone; a live client
(multiclient) skips cleanup. See
[README_LINUX_WINE.md](README_LINUX_WINE.md#3-community-mods-and-companion-hooks).

Hooks that run to completion (`run_hook`, used by the GUI before/after-patch
hooks) go through `cmd /C`. When the hook's program needs administrator rights
(exit code 740, or cmd's "requires elevation" message), the hook runs again
through ShellExecuteEx with the `runas` verb, which shows the UAC prompt.

On Linux the hook shell gets the resolved Wine/Proton runner and prefix
(`MABI_WINE`, `WINE`, `WINEPREFIX` or `STEAM_COMPAT_*`). A bare `wine` word,
`$MABI_WINE` / `${MABI_WINE:-wine}` / `$WINE`, or a bare `.exe` first token is
rewritten to the runner (including `run` for a Proton `proton` script); a bare
`.exe` program is also resolved against the install folder and its `appdata/`.

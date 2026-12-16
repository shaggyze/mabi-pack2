# Handoff: Linux/Wine launch rules that differ from Windows

From the Auryn window-mode session on 2026-12-15 (GE-Proton 11-17, prefix
~/.local/share/mabi-proton-compat/pfx). These are observations about mabi-pack2; no code was changed there.

## 1. --no-wait drops the Nexon SDK pipe server on the Wine side

src/launcher/launch.rs (run_child, Linux/macOS -> Wine handoff) passes --no-wait to the Windows
mabi-patcher.exe. In the Windows launcher::launch(...) (same file), the watcher thread that owns the
PipeServer/SDK pipe for the game is only joined when wait == true:

    let watcher = std::thread::spawn(move || { WaitForSingleObject(game, INFINITE); ... pipe.stop(); ... });
    if wait { let _ = watcher.join(); }
    Ok(pid)

With --no-wait, the Windows process returns from launch() and exits, so the SDK pipe server dies right after
MABI_LAUNCH_STARTED. The game still reaches the login screen without it, so this is easy to miss, but the
pipe is needed for the session/SDK requests. Under Wine the Linux side should keep the Wine child resident
serving the pipe while the Linux CLI/GUI returns after MABI_LAUNCH_STARTED (e.g. a --serve-after-return flag,
or skip --no-wait for the Wine child and detach/daemonize the wait in the Linux parent).

Evidence: GUI log "SDK pipe before launch: The Nexon SDK pipe is free." then MABI_LAUNCH_STARTED and no
"pipe: client pid ... connected" lines; nexon_client.exe stub and mabi-patcher.exe are already gone while the
game is running (ps shows only Client/Auryn/GUI).

## 2. Stale BlackCipher64.aes zombies poison the next launch

After a client exits under GE-Proton, BlackCipher can remain as a <defunct> (zombie) process parented to
systemd --user. If the next game launch reuses the same wineserver, the client/NGS can see the old BC as
already running and never spawn a new one: the Mabinogi window appears (or is mapped by the game at its own
windowed size) but stays black, no D3D EndScene, and the client exits after ~5 min. wineserver -k before
relaunch clears the Wine process table and the game launches normally.
Auryn's FindMatchingBlackCipher already ignores BCs created more than 5 s before the client, but the game
itself still waits on the stale BC. A launcher/worker cleanup step should terminate stale BlackCipher
processes when no live Client owns them, or each session should start from a clean wineserver.

## 3. Launch path differences between GUI and CLI

GUI (gui/src-tauri/src/lib.rs) launches Wine with --client "C:...appdata/Client.exe" while the CLI
(mabi-patcher launch -c ~/.wine/...) passes --client "Z:/home/shaggy/.wine/.../Client.exe". Both resolve to
the same prefix path, but normalize the path in the handoff to avoid two code paths.
The GUI also sets AURYN_PROFILE_NAME / AURYN_CLIENT_INDEX process-wide before the pre-launch hook; those are
filtered from Client.exe by create_suspended (suffix _PROFILE_NAME etc.) and mirrored by Auryn into
%TEMP%/auryn_ctx_<pid>.txt, so no change is needed there.

## 4. Not confirmed / next test

- Some Wine launches (GUI and CLI) show a black game window with no first EndScene for 5 min, while other runs
  render the login screen. Observed in the same session alongside stale-BC zombies; need a clean repro (fresh
  wineserver, no zombie BC, game window on the active workspace/foreground) before blaming the overlay or the
  new BC clean-read payload. The old Dec 11 Auryn build reached login reliably; the new payload sometimes
  leaves BC stuck in its temp-file scan (e.g. 68 temp writes then nothing) and the client never initialises
  D3D. Follow up separately.
- The game's own HKCU\Software\Nexon\Mabinogi WindowMode values matter (see Auryn HANDOFF): 0 = normal
  framed window, 1 = client switches Wine's emulated display mode and maps a WS_POPUP window over the monitor
  (WM latches _NET_WM_STATE_FULLSCREEN). If mabi-patcher ever writes/overrides window settings, use
  WindowMode=0 + Width/Height. Auryn's loader now sets these before Client.exe starts.

---

_Status from the mabi-pack2 side (2026-12-15 evening):_

- **Item 1 fixed** in `src/launcher/launch.rs`: the Linux->Wine handoff no longer passes `--no-wait`.
  The Windows helper stays resident for the session so its `PipeServer`/ticket mapping keeps serving
  the SDK pipe; the Linux side returns after `MABI_LAUNCH_STARTED` (or waits for the game with `--wait`).
- **Item 3 fixed** by the same file: a path-like `MABI_WINE` (e.g. the `proton-wine` wrapper) only uses a
  sibling `winepath`; with none it now uses the plain `Z:\` mapping instead of `winepath` from `PATH`.
  That old fallback ran system Wine (10.0) against the GE-Proton (11.0) prefix: `wineboot --init`,
  `setupapi` and a second wineserver rewrote `system32`/`syswow64`/the registry while the game started.
- **Item 2** (stale `BlackCipher64.aes` zombies poisoning the next launch in the same wineserver) is not
  handled by the launcher yet; `wineserver -k` before a launch with no live Client clears it.
- **Item 4** (WindowMode / black-window repro) is on the Auryn side; mabi-patcher does not write window
  settings.

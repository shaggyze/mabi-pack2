#!/usr/bin/env bash
# Installs mabi-patcher for the current user straight from https://shaggyze.website/mabipatcher.
# No admin prompt.
#
# Paste into a terminal (bash), or run the one-liner below. The whole file can also be
# copied and pasted into a shell; it needs curl or wget (plus tar for the Proton
# download; python3 is optional and only used to read existing config hints).
#
#   curl -fsSL https://shaggyze.website/mabipatcher/install.sh | bash
#
# Options (environment variables, so they survive the one-liner):
# A leading ~/ in any path option below is expanded to $HOME.
#   MABI_PATCHER_BASE_URL=<url>   mirror of the site folder (default https://shaggyze.website/mabipatcher)
#   MABI_PATCHER_DIR=<folder>     install folder (default: %LOCALAPPDATA%\Programs\mabi-patcher on
#                                 Windows; on Linux/macOS: $XDG_DATA_HOME/mabi-patcher, else
#                                 ~/.local/share/mabi-patcher). The app finds the default install
#                                 folder under $XDG_DATA_HOME the same way.
#   MABI_PATCHER_BIN=<folder>     where launcher symlinks go (Linux/macOS, default ~/.local/bin)
#   MABI_PATCHER_NO_DESKTOP=1     skip the desktop entry (Linux) / shortcuts (Windows)
#   MABI_PATCHER_LAUNCH=1         start the app after installing
#
# Linux Wine/Proton setup (all optional):
#   MABI_WINE_ENV_FILE=<file>     runner config written by the installer
#                                 (default: $XDG_CONFIG_HOME/mabi-patcher/wine.env, else
#                                 ~/.config/mabi-patcher/wine.env)
#   MABI_PATCHER_RUNNER=auto|proton|wine
#                                 pick the runner (default auto: reuse an existing setup)
#   MABI_PATCHER_PROTON_DIR=<dir> use this Proton/GE-Proton folder (contains proton)
#   MABI_PATCHER_PROTON_URL=<url> download GE-Proton from this tar.gz instead of GitHub
#                                 (file:// is accepted; plain http:// is warned about)
#   MABI_PATCHER_WINE=<file>      use this Wine binary (default: wine on PATH)
#   MABI_PATCHER_PREFIX=<dir>     Wine prefix (or Proton compat .../pfx) to use/create
#   MABI_PATCHER_COMPAT=<dir>     Proton compat dir (its prefix is <dir>/pfx)
#   MABI_PATCHER_GAME_PATH=<dir>  game folder to record (appdata or install folder; default:
#                                 found game, else <prefix>/drive_c/Nexon/Library/mabinogi/appdata)
#   MABI_PATCHER_INSTALL_WINE=auto|0|1
#                                 install system Wine with the package manager when missing
#                                 (auto: only when root/passwordless sudo is available, and
#                                 when RUNNER=wine or Proton download fails; 0 never; 1 always
#                                 try). Default auto.
#   MABI_PATCHER_SKIP_WINE_SETUP=1  install files only; skip runner/prefix/env setup
#   MABI_PATCHER_FORCE_SETUP=1    ignore an existing wine.env and detect/configure afresh
#
# Process-environment overrides: when the MABI_PATCHER_* option for the same thing is unset,
# WINEPREFIX (prefix), STEAM_COMPAT_DATA_PATH (Proton compat), MABI_GAME_PATH (game folder),
# MABI_WINE_EXE (helper recorded in wine.env) and STEAM_COMPAT_CLIENT_INSTALL_PATH are treated
# as explicit values, matching what the app itself prefers at launch. MABI_PATCHER_* wins.
#
# On Linux the installer also puts the Windows helper at $DEST/mabi-patcher.exe and writes
# a shell-friendly wine.env (MABI_WINE, MABI_WINE_KIND, WINEPREFIX, STEAM_COMPAT_DATA_PATH
# for Proton, STEAM_COMPAT_CLIENT_INSTALL_PATH for Proton (always written; falls back to
# ~/.steam/root, which GE-Proton needs even on a Steam-less machine), MABI_WINE_EXE,
# MABI_GAME_PATH). Existing games are recognised in all seven Nexon install layouts
# (Nexon/Library/mabinogi, Program Files/... and the older Nexon/Mabinogi variants, each with
# appdata/Client.exe or Client.exe directly), in ~/.wine*, mabi-patcher and Proton prefixes,
# Steam/Flatpak compatdata, and in the config/profile hints (profiles are read from both
# $XDG_CONFIG_HOME/mabi-patcher and ~/.config/mabi-patcher).
#
# Explicit MABI_PATCHER_PREFIX / MABI_PATCHER_COMPAT / MABI_PATCHER_GAME_PATH (or the matching
# process env above) keep the setup inside those paths: the installer does not borrow a game
# or prefix from elsewhere. A Proton script or proton-* wrapper given as MABI_WINE is treated
# as Proton (like the app does); wrappers own their prefix, so the installer skips
# wineboot/overrides for them and lets the wrapper's first launch initialise it. System Wine
# is never pointed at a Proton pfx/compat directory: a game that only exists in a Proton pfx
# without Proton available is kept via its Z: path next to a dedicated Wine prefix.
#
# Option values and obvious conflicts are validated before anything is downloaded or installed.
# Temporary downloads owned by a run are removed on EXIT/INT/TERM. A path-like Wine runner without
# an executable sibling wineboot is refused when its prefix is uninitialised (PATH wineboot is only
# used for a bare wine/wine64 runner); an already-initialised prefix with its overrides still works.
set -u

BASE="${MABI_PATCHER_BASE_URL:-https://shaggyze.website/mabipatcher}"
BASE="${BASE%/}"
NO_DESKTOP="${MABI_PATCHER_NO_DESKTOP:-0}"
LAUNCH="${MABI_PATCHER_LAUNCH:-0}"
DEFAULT_PROTON_URL="https://github.com/GloriousEggroll/proton-ge-custom/releases/download/GE-Proton11-17/GE-Proton11-17-x86_64.tar.gz"

say()  { printf '  %s\n' "$*"; }
die()  { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

url_get() {  # url_get URL [output]
    if [ "$#" -ge 2 ]; then
        if have curl; then curl -fsSL --retry 2 "$1" -o "$2"; else wget -qO "$2" "$1"; fi
    else
        if have curl; then curl -fsSL --retry 2 "$1"; else wget -qO- "$1"; fi
    fi
}

# fetch_file URL OUTFILE MINSIZE - saves only a real file. The site answers unknown paths
# with its SPA index.html (about 1.7 kB, text/html), so a small or HTML payload is rejected.
fetch_file() {
    local url=$1 out=$2 min=$3 size head32
    rm -f "$out"
    url_get "$url" "$out" || { rm -f "$out"; return 1; }
    [ -f "$out" ] || return 1
    size=$(wc -c < "$out" | tr -d ' ')
    if [ "$size" -lt "$min" ]; then rm -f "$out"; return 1; fi
    head32=$(head -c 32 "$out" 2>/dev/null | tr -d '\000' | tr 'A-Z' 'a-z')
    case "$head32" in
        '<!doctype'*|'<html'*|'<!doctype'*) rm -f "$out"; return 1 ;;
    esac
    return 0
}

is_elf() {
    local magic
    [ -s "$1" ] || return 1
    magic=$(head -c 4 "$1" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
    [ "$magic" = "7f454c46" ]
}

is_pe() {
    local magic
    [ -s "$1" ] || return 1
    magic=$(head -c 2 "$1" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
    [ "$magic" = "4d5a" ]
}

run_limit() {  # run_limit SECONDS COMMAND...
    local secs=$1
    shift
    if have timeout; then timeout "$secs" "$@"; else "$@"; fi
}

resolve_cmd() {  # resolve_cmd PATH-OR-NAME -> prints absolute executable path
    local c=$1 p
    case "$c" in
        */*)
            if [ -x "$c" ]; then printf '%s' "$c"; return 0; fi
            return 1 ;;
        *)
            p=$(command -v "$c" 2>/dev/null) || p=""
            if [ -n "$p" ] && [ -x "$p" ]; then printf '%s' "$p"; return 0; fi
            return 1 ;;
    esac
}

expand_path() {  # expand a leading ~/ (path options are stored expanded)
    case "$1" in
        '~') printf '%s' "$HOME" ;;
        '~/'*) printf '%s/%s' "$HOME" "${1:2}" ;;
        *) printf '%s' "$1" ;;
    esac
}

check_url_secure() {  # check_url_secure LABEL URL - warn on plain http:// outside loopback
    local label=$1 url=$2
    case "$url" in
        http://localhost|http://localhost:*|http://127.0.0.1|http://127.0.0.1:*|http://\[::1\]|http://\[::1\]:*) ;;
        http://*)
            say "warning: $label uses plain http:// ($url); downloads are not authenticated - prefer https://" ;;
    esac
}

is_proton_like_runner() {  # runner path/name that the app classifies as Proton
    local raw=$1 base low
    base="${raw##*/}"
    low=$(printf '%s' "$base" | tr 'A-Z' 'a-z')
    case "$low" in proton*) return 0 ;; esac
    low=$(printf '%s' "$raw" | tr 'A-Z' 'a-z')
    case "$low" in
        *compatibilitytools.d*|*steamapps/common/proton*) return 0 ;;
    esac
    return 1
}

is_direct_proton_runner() {  # the real proton script (not a proton-* wrapper); mirrors wine_env
    local raw=$1 base low parent
    base="${raw##*/}"
    low=$(printf '%s' "$base" | tr 'A-Z' 'a-z')
    if [ "$low" = proton ]; then return 0; fi
    case "$low" in
        proton*)
            parent="${raw%/*}"
            if [ -d "$parent/files" ] || [ -f "$parent/compatibilitytool.vdf" ]; then return 0; fi ;;
    esac
    return 1
}

runner_kind_for() {  # runner_kind_for RUNNER [KIND_HINT] -> proton|wine (same rules as wine_env)
    local raw=$1 hint=${2:-}
    if is_proton_like_runner "$raw"; then printf 'proton'; return 0; fi
    if [ "$hint" = proton ]; then printf 'proton'; return 0; fi
    if [ "$hint" = wine ]; then printf 'wine'; return 0; fi
    printf 'wine'
}

is_proton_prefix_path() {  # prefix/compat paths owned by Proton (never hand these to system Wine)
    local p=$1
    case "$p" in
        */pfx|*/pfx/) return 0 ;;
        */proton-compat|*/proton-compat/*) return 0 ;;
        */mabi-proton-compat|*/mabi-proton-compat/*) return 0 ;;
        */steamapps/compatdata|*/steamapps/compatdata/*) return 0 ;;
    esac
    return 1
}

path_under() {  # path_under PATH DIR
    case "$1" in
        "$2"|"$2"/*) return 0 ;;
    esac
    return 1
}

# Temp paths owned by this installer run. On EXIT/INT/TERM only these are removed (never user dirs).
TEMP_NATIVE_PART=""
TEMP_HELPER_PART=""
TEMP_PROTON_TARBALL=""
TEMP_PROTON_DIR=""
TEMP_ENV_TMP=""
WINE_RAW=""

cleanup_temp_paths() {
    local f
    trap - EXIT INT TERM
    for f in "${TEMP_NATIVE_PART:-}" "${TEMP_HELPER_PART:-}" "${TEMP_PROTON_TARBALL:-}" "${TEMP_ENV_TMP:-}"; do
        if [ -n "$f" ]; then rm -f "$f" 2>/dev/null || true; fi
    done
    if [ -n "${TEMP_PROTON_DIR:-}" ]; then rm -rf "$TEMP_PROTON_DIR" 2>/dev/null || true; fi
}
on_exit_trap() { local rc=$?; cleanup_temp_paths; exit "$rc"; }
on_int_trap() { cleanup_temp_paths; exit 130; }
on_term_trap() { cleanup_temp_paths; exit 143; }
trap on_exit_trap EXIT
trap on_int_trap INT
trap on_term_trap TERM

proton_runner_from_dir() {
    local d="${1%/}"
    if [ -x "$d/proton" ]; then printf '%s' "$d/proton"; return 0; fi
    if [ -x "$d" ] && [ "${d##*/}" = proton ]; then printf '%s' "$d"; return 0; fi
    return 1
}

make_log_file() {  # mktemp in a writable temp dir; $DEST is the last resort
    local d f
    for d in "${TMPDIR:-/tmp}" /tmp "$DEST"; do
        [ -d "$d" ] || continue
        f=$(mktemp "$d/mabi-patcher-wine-XXXXXX" 2>/dev/null) && { printf '%s' "$f"; return 0; }
    done
    return 1
}

normalize_game_dir() {  # hint dir/exe -> game folder to record (appdata if present, else the dir)
    local d
    d=$(expand_path "$1")
    d="${d%/}"
    if [ -f "$d" ]; then
        case "${d##*/}" in
            [Cc]lient.exe|[Cc]lient.EXE) d="${d%/*}" ;;
            *) return 1 ;;
        esac
    fi
    [ -d "$d" ] || return 1
    if [ -f "$d/Client.exe" ]; then printf '%s' "$d"; return 0; fi
    if [ -f "$d/appdata/Client.exe" ]; then printf '%s' "$d/appdata"; return 0; fi
    return 1
}

derive_prefix() {  # prefix of any path under <prefix>/drive_c/...
    local p
    p=$(expand_path "$1")
    p="${p%/}"
    case "$p" in
        */drive_c/*) printf '%s' "${p%%/drive_c/*}"; return 0 ;;
    esac
    return 1
}

sq() {  # single-quote a value for the env file
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

env_value() {  # env_value FILE KEY -> value with matching outer quotes stripped
    local line v
    line=$(grep -m1 "^$2=" "$1" 2>/dev/null) || return 1
    v="${line#*=}"
    case "$v" in
        \'*\') v="${v#\'}"; v="${v%\'}" ;;
        \"*\") v="${v#\"}"; v="${v%\"}" ;;
    esac
    printf '%s' "$v"
}

if have curl || have wget; then :; else die 'needs curl or wget'; fi
check_url_secure "MABI_PATCHER_BASE_URL" "$BASE"

# Desktop entry (Linux/macOS): Exec only launches the app; the app reads wine.env itself.
install_desktop_entry() {
    local desktop_dir icon
    [ "$NO_DESKTOP" = '1' ] && return 0
    desktop_dir="${DATA_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}}/applications"
    desktop_file="$desktop_dir/mabi-patcher.desktop"
    mkdir -p "$desktop_dir" || { say "could not create $desktop_dir"; return 0; }
    icon='applications-games'
    if fetch_file "$BASE/favicon.png" "$DEST/icon.png" 1000; then icon="$DEST/icon.png"; fi
    cat > "$desktop_file" <<EOF
[Desktop Entry]
Type=Application
Name=mabi-patcher
Comment=Mabinogi patcher, mod manager and archive tools
Exec="$DEST/mabi-patcher"
Icon=$icon
Terminal=false
Categories=Game;Utility;
StartupWMClass=mabi-patcher
EOF
    say "desktop entry   $desktop_file"
}

# ── Which platform? ──────────────────────────────────────────────────────────
RAW_OS=$(uname -s 2>/dev/null || echo unknown)
case "$RAW_OS" in
    Linux)      PLATFORM=linux ;;
    Darwin)     PLATFORM=macos ;;
    MINGW*|MSYS*|CYGWIN*) PLATFORM=windows ;;
    *)          die "unsupported OS: $RAW_OS" ;;
esac
if [ "$PLATFORM" = linux ] && grep -qi microsoft /proc/version 2>/dev/null; then
    echo 'WSL detected: the desktop app must be installed on the Windows side.'
    echo 'Run this in cmd (or Git Bash) on Windows instead:'
    echo '  curl.exe -L --create-dirs -o "%LOCALAPPDATA%\Programs\mabi-patcher\mabi-patcher.exe" https://shaggyze.website/mabipatcher/mabi-patcher.exe'
    die 'refusing to install a Linux build inside WSL'
fi

# ── Windows (Git Bash / MSYS / Cygwin) ───────────────────────────────────────
if [ "$PLATFORM" = windows ]; then
    DEST=$(expand_path "${MABI_PATCHER_DIR:-}")
    if [ -z "$DEST" ]; then
        base="${LOCALAPPDATA:-$HOME/AppData/Local}"
        if have cygpath; then base=$(cygpath -u "$base"); fi
        DEST="$base/Programs/mabi-patcher"
    fi
    echo
    echo 'mabi-patcher installer (Windows)'
    say "source:         $BASE"
    say "install folder: $DEST"
    mkdir -p "$DEST"
    tmp="$DEST/mabi-patcher.exe.part"
    TEMP_HELPER_PART="$tmp"
    fetch_file "$BASE/mabi-patcher.exe" "$tmp" 5000000 || { rm -f "$tmp"; die "could not download $BASE/mabi-patcher.exe"; }
    # Windows locks a running exe: close it before replacing the file.
    if have powershell; then
        powershell -NoProfile -Command "Get-Process mabi-patcher -ErrorAction SilentlyContinue | Stop-Process -Force" >/dev/null 2>&1 || true
    fi
    mv -f "$tmp" "$DEST/mabi-patcher.exe"
    TEMP_HELPER_PART=""
    win_exe=$(printf '%s' "$DEST/mabi-patcher.exe" | sed -e 's|^/c/|C:/|')
    if have cygpath; then win_exe=$(cygpath -w "$DEST/mabi-patcher.exe"); fi
    say "mabi-patcher.exe $win_exe"
    if [ "$NO_DESKTOP" != '1' ] && have powershell; then
        if MABI_EXE="$win_exe" powershell -NoProfile -Command '
            $exe = $env:MABI_EXE
            $shell = New-Object -ComObject WScript.Shell
            foreach ($folder in @([Environment]::GetFolderPath("Programs"), [Environment]::GetFolderPath("Desktop"))) {
                if (-not $folder) { continue }
                $shortcut = $shell.CreateShortcut((Join-Path $folder "mabi-patcher.lnk"))
                $shortcut.TargetPath = $exe
                $shortcut.WorkingDirectory = Split-Path $exe
                $shortcut.IconLocation = $exe + ",0"
                $shortcut.Description = "Mabinogi patcher"
                $shortcut.Save()
            }
        ' >/dev/null 2>&1; then
            say 'shortcuts       Start Menu + Desktop'
        else
            say 'could not create shortcuts; the app still runs from the install folder'
        fi
    fi
    echo
    echo 'Installed mabi-patcher'
    echo "  $win_exe"
    echo ''
    echo 'Run it from the Start Menu shortcut, or with:'
    echo "  \"$win_exe\""
    echo 'CLI:  "'"$win_exe"'" list -i <archive.it>'
    echo ''
    echo 'Uninstall: delete the install folder and the shortcuts.'
    if [ "$LAUNCH" = '1' ] && have powershell; then
        MABI_EXE="$win_exe" powershell -NoProfile -Command 'Start-Process $env:MABI_EXE' >/dev/null 2>&1 || true
    fi
    exit 0
fi

# ── Linux / macOS ────────────────────────────────────────────────────────────
DATA_HOME=$(expand_path "${XDG_DATA_HOME:-$HOME/.local/share}")
CONFIG_HOME=$(expand_path "${XDG_CONFIG_HOME:-$HOME/.config}")
DEST=$(expand_path "${MABI_PATCHER_DIR:-$DATA_HOME/mabi-patcher}")
BIN=$(expand_path "${MABI_PATCHER_BIN:-$HOME/.local/bin}")
desktop_file="$DATA_HOME/applications/mabi-patcher.desktop"

if [ "$PLATFORM" = linux ]; then
    # Validate option values and obvious conflicts BEFORE downloading or installing anything.
    V_RUNNER="${MABI_PATCHER_RUNNER:-auto}"
    case "$V_RUNNER" in
        auto|proton|wine) ;;
        *) die "MABI_PATCHER_RUNNER must be auto, proton or wine (got '$V_RUNNER')" ;;
    esac
    if [ -n "${MABI_WINE_KIND:-}" ]; then
        case "$MABI_WINE_KIND" in
            proton|wine) ;;
            *) die "MABI_WINE_KIND must be proton or wine (got '$MABI_WINE_KIND')" ;;
        esac
    fi
    V_IW="${MABI_PATCHER_INSTALL_WINE:-auto}"
    case "$V_IW" in
        auto|0|1) ;;
        *) die "MABI_PATCHER_INSTALL_WINE must be auto, 0 or 1 (got '$V_IW')" ;;
    esac
    V_PDIR=$(expand_path "${MABI_PATCHER_PROTON_DIR:-}")
    V_PURL="${MABI_PATCHER_PROTON_URL:-}"
    V_WINE=$(expand_path "${MABI_PATCHER_WINE:-}")
    V_COMPAT=$(expand_path "${MABI_PATCHER_COMPAT:-${STEAM_COMPAT_DATA_PATH:-}}")
    V_MWINE=$(expand_path "${MABI_WINE:-}")
    V_ENVWINE=$(expand_path "${WINE:-}")
    if [ -n "$V_WINE" ]; then resolve_cmd "$V_WINE" >/dev/null || die "MABI_PATCHER_WINE is not an executable: $V_WINE"; fi
    if [ -n "$V_MWINE" ]; then resolve_cmd "$V_MWINE" >/dev/null || die "MABI_WINE is not an executable: $V_MWINE"; fi
    if [ -n "$V_ENVWINE" ]; then resolve_cmd "$V_ENVWINE" >/dev/null || die "WINE is not an executable: $V_ENVWINE"; fi
    if [ -n "$V_PDIR" ]; then
        [ -n "$(proton_runner_from_dir "$V_PDIR" || true)" ] || die "no executable proton found in MABI_PATCHER_PROTON_DIR=$V_PDIR (expected $V_PDIR/proton)"
    fi
    V_EW_PROTON=0
    if [ -n "$V_WINE" ] && is_proton_like_runner "$V_WINE"; then V_EW_PROTON=1; fi
    if [ "$V_RUNNER" = wine ] && { [ -n "$V_PDIR" ] || [ -n "$V_PURL" ] || [ -n "$V_COMPAT" ]; }; then
        die "Proton options (MABI_PATCHER_PROTON_DIR/PROTON_URL/COMPAT, or env STEAM_COMPAT_DATA_PATH) cannot be combined with MABI_PATCHER_RUNNER=wine"
    fi
    if [ -n "$V_WINE" ] && [ "$V_EW_PROTON" != 1 ]; then
        if [ "$V_RUNNER" = proton ]; then
            die "MABI_PATCHER_WINE (a Wine binary) cannot be combined with Proton options/runner"
        elif [ "$V_RUNNER" = auto ] && { [ -n "$V_PDIR" ] || [ -n "$V_PURL" ] || [ -n "$V_COMPAT" ]; }; then
            die "MABI_PATCHER_WINE (a Wine binary) cannot be combined with Proton options/runner"
        fi
    fi
fi

echo
echo 'mabi-patcher installer'
say "source:         $BASE"
say "install folder: $DEST"
mkdir -p "$DEST" "$BIN"

# The site publishes whichever Linux builds exist; try the known names in order.
got=""
NATIVE_NAME=""
TEMP_NATIVE_PART="$DEST/mabi-patcher.part"
for name in mabi-patcher-gui-linux-x86_64 mabi-patcher-linux-x86_64 mabi-patcher-linux; do
    if fetch_file "$BASE/$name" "$DEST/mabi-patcher.part" 1000000 2>/dev/null; then
        if [ "$PLATFORM" = linux ] && ! is_elf "$DEST/mabi-patcher.part"; then
            say "rejected $name: not an ELF executable"
            rm -f "$DEST/mabi-patcher.part"
            continue
        fi
        mv -f "$DEST/mabi-patcher.part" "$DEST/mabi-patcher"
        chmod +x "$DEST/mabi-patcher"
        got=$name
        NATIVE_NAME="$name"
        say "mabi-patcher    $DEST/mabi-patcher ($name)"
        break
    fi
done
rm -f "$DEST/mabi-patcher.part"
TEMP_NATIVE_PART=""
if [ -z "$got" ]; then
    if [ "$PLATFORM" = macos ]; then
        die 'no macOS build is published on the site yet. Build from source (docs/BUILD_TARGETS.md).'
    fi
    cat <<EOF

No native Linux build is published at $BASE yet. Build one from the repository:

    git clone https://github.com/shaggyze/mabi-pack2.git
    cd mabi-pack2
    ./build-linux.sh

then copy release/mabi-patcher-gui-linux-x86_64 anywhere you like (docs/BUILD_TARGETS.md
and docs/README_LINUX_WINE.md list the system packages). The Windows exe on the site also
runs under Wine for the CLI:

    curl -fsSL $BASE/mabi-patcher.exe -o mabi-patcher.exe
    wine mabi-patcher.exe list -i <archive.it>
EOF
    exit 1
fi

if [ "$PLATFORM" = macos ]; then
    ln -sf "$DEST/mabi-patcher" "$BIN/mabi-patcher"
    say "launcher        $BIN/mabi-patcher"
    install_desktop_entry
    case ":$PATH:" in
        *":$BIN:"*) ;;
        *) echo
           say "note: $BIN is not on PATH; add this to your shell profile:"
           say "  export PATH=\"$BIN:\$PATH\"" ;;
    esac
    echo
    echo 'Installed mabi-patcher'
    echo "  $DEST/mabi-patcher"
    echo
    echo 'macOS: Wine/Proton prefix setup is Linux-only; set MABI_WINE/MABI_WINE_EXE yourself'
    echo 'if you launch the game through Wine (docs/LAUNCH.md).'
    echo
    if [ -e "$desktop_file" ]; then
        echo "Uninstall: rm -rf '$DEST' '$BIN/mabi-patcher' '$desktop_file'"
    else
        echo "Uninstall: rm -rf '$DEST' '$BIN/mabi-patcher'"
    fi
    if [ "$LAUNCH" = '1' ]; then
        ( "$DEST/mabi-patcher" >/dev/null 2>&1 & ) || say 'could not start the app'
    fi
    exit 0
fi

# ── Linux: Windows helper (runs the launch/session hand-off inside Wine) ─────
HELPER_NAME=""
helper_ok=0
TEMP_HELPER_PART="$DEST/mabi-patcher.exe.part"
for name in mabi-patcher-win-x86_64.exe mabi-patcher.exe; do
    if fetch_file "$BASE/$name" "$DEST/mabi-patcher.exe.part" 5000000 2>/dev/null; then
        if ! is_pe "$DEST/mabi-patcher.exe.part"; then
            say "rejected $name: not a Windows PE executable"
            rm -f "$DEST/mabi-patcher.exe.part"
            continue
        fi
        mv -f "$DEST/mabi-patcher.exe.part" "$DEST/mabi-patcher.exe"
        chmod +x "$DEST/mabi-patcher.exe"
        HELPER_NAME="$name"
        helper_ok=1
        say "mabi-patcher.exe $DEST/mabi-patcher.exe ($name)"
        break
    fi
done
rm -f "$DEST/mabi-patcher.exe.part"
TEMP_HELPER_PART=""
if [ "$helper_ok" != 1 ]; then
    die "no Windows helper found at $BASE (tried mabi-patcher-win-x86_64.exe and mabi-patcher.exe). The Linux app needs mabi-patcher.exe next to it for the Wine launch hand-off."
fi

ln -sf "$DEST/mabi-patcher" "$BIN/mabi-patcher"
ln -sf "$DEST/mabi-patcher.exe" "$BIN/mabi-patcher.exe"
say "launcher        $BIN/mabi-patcher"
say "launcher        $BIN/mabi-patcher.exe"
install_desktop_entry

# ── Linux Wine/Proton helpers ────────────────────────────────────────────────

is_pfx_prefix() { case "$1" in */pfx) return 0 ;; esac; return 1; }

compat_for_prefix() {
    case "$1" in
        */pfx) printf '%s' "${1%/pfx}"; return 0 ;;
    esac
    return 1
}

steam_root_for_prefix() {
    case "$1" in
        */steamapps/compatdata/*/pfx) printf '%s' "${1%/steamapps/compatdata/*/pfx}"; return 0 ;;
    esac
    return 1
}

steam_roots() {
    local r
    if [ -n "${EXP_CCLIENT:-}" ] && [ -d "${EXP_CCLIENT:-}" ]; then
        printf '%s\n' "$EXP_CCLIENT"
    fi
    for r in "$HOME/.steam/root" "$HOME/.steam/steam" "$HOME/.local/share/Steam" \
             "$HOME/.var/app/com.valvesoftware.Steam/.local/share/Steam" \
             "$HOME/.var/app/com.valvesoftware.Steam/data/Steam"; do
        [ -d "$r" ] && printf '%s\n' "$r"
    done
    return 0
}

first_steam_root() {
    local all r
    all=$(steam_roots)
    while IFS= read -r r; do
        if [ -n "$r" ]; then printf '%s' "$r"; return 0; fi
    done <<STEAM_EOF
$all
STEAM_EOF
    return 1
}

compat_client_for() {
    local r
    if [ -n "${EXP_CCLIENT:-}" ]; then printf '%s' "$EXP_CCLIENT"; return 0; fi
    r=$(steam_root_for_prefix "$1" || true)
    if [ -n "$r" ] && [ -d "$r" ]; then printf '%s' "$r"; return 0; fi
    r=$(first_steam_root || true)
    if [ -n "$r" ]; then printf '%s' "$r"; return 0; fi
    printf '%s' "$HOME/.steam/root"
    return 0
}

hint_game_paths() {
    local cfg_dir cfg prof val found seen
    seen=""
    for cfg_dir in "$CONFIG_HOME" "$HOME/.config"; do
        [ -n "$cfg_dir" ] || continue
        case "$seen" in *"|$cfg_dir|"*) continue ;; esac
        seen="$seen|$cfg_dir|"
        cfg="$cfg_dir/com.shaggyze.mabi-patcher/config.json"
        if [ -f "$cfg" ]; then
            val=""
            if have python3; then
                val=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); v=d.get("patcher_game_path",""); print(v if isinstance(v,str) else "")' "$cfg" 2>/dev/null || true)
            fi
            if [ -z "$val" ]; then
                val=$(sed -n 's/.*"patcher_game_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$cfg" 2>/dev/null | sed -n '1p')
            fi
            if [ -n "$val" ]; then printf '%s\n' "$(expand_path "$val")"; fi
        fi
    done
    seen=""
    for cfg_dir in "$CONFIG_HOME" "$HOME/.config"; do
        [ -n "$cfg_dir" ] || continue
        case "$seen" in *"|$cfg_dir|"*) continue ;; esac
        seen="$seen|$cfg_dir|"
        prof="$cfg_dir/mabi-patcher/profiles.json"
        if [ -f "$prof" ]; then
            found=""
            if have python3; then
                found=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); print("\n".join(p.get("client_dir","") for p in d.get("profiles",[]) if isinstance(p.get("client_dir",""),str) and p.get("client_dir","")))' "$prof" 2>/dev/null || true)
            fi
            if [ -n "$found" ]; then
                while IFS= read -r val; do
                    if [ -n "$val" ]; then printf '%s\n' "$(expand_path "$val")"; fi
                done <<PROF_EOF
$found
PROF_EOF
            else
                grep -o '"client_dir"[[:space:]]*:[[:space:]]*"[^"]*"' "$prof" 2>/dev/null | sed -n 's/.*"\([^"]*\)"$/\1/p'
            fi
        fi
    done
    return 0
}

hint_prefixes() {
    local h p
    while IFS= read -r h; do
        [ -n "$h" ] || continue
        p=$(derive_prefix "$h" || true)
        if [ -n "$p" ]; then printf '%s\n' "$p"; fi
    done <<HINT_EOF
${HINT_PATHS:-}
HINT_EOF
    return 0
}

game_for_prefix() {  # game_for_prefix PREFIX -> game folder (appdata when present, else install dir)
    local prefix=$1 h p g d
    [ -n "$prefix" ] || return 1
    while IFS= read -r h; do
        [ -n "$h" ] || continue
        p=$(derive_prefix "$h" || true)
        [ -n "$p" ] || continue
        [ "$p" = "$prefix" ] || continue
        g=$(normalize_game_dir "$h" || true)
        if [ -n "$g" ]; then printf '%s' "$g"; return 0; fi
    done <<HINT_EOF
${HINT_PATHS:-}
HINT_EOF
    for d in \
        "Nexon/Library/mabinogi" \
        "Program Files/Nexon/Library/mabinogi" \
        "Program Files (x86)/Nexon/Library/mabinogi" \
        "Nexon/Mabinogi" \
        "Program Files/Nexon/Mabinogi" \
        "Program Files (x86)/Nexon/Mabinogi" \
        "Program Files (x86)/Mabinogi"; do
        if [ -f "$prefix/drive_c/$d/appdata/Client.exe" ]; then
            printf '%s' "$prefix/drive_c/$d/appdata"; return 0
        fi
        if [ -f "$prefix/drive_c/$d/Client.exe" ]; then
            printf '%s' "$prefix/drive_c/$d"; return 0
        fi
    done
    return 1
}

proton_prefix_candidates() {
    local h p r
    while IFS= read -r h; do
        [ -n "$h" ] || continue
        p=$(derive_prefix "$h" || true)
        if [ -n "$p" ] && is_proton_prefix_path "$p"; then printf '%s\n' "$p"; fi
    done <<HINT_EOF
${HINT_PATHS:-}
HINT_EOF
    for p in \
        "$DEST/proton-compat/pfx" \
        "$DATA_HOME/mabi-patcher/proton-compat/pfx" \
        "$HOME/.local/share/mabi-patcher/proton-compat/pfx" \
        "$HOME/.local/share/mabi-proton-compat/pfx" \
        "$DATA_HOME/mabi-proton-compat/pfx"; do
        printf '%s\n' "$p"
    done
    for p in "$HOME"/.local/share/*/pfx "$DATA_HOME"/*/pfx; do
        [ -d "$p" ] && printf '%s\n' "$p"
    done
    while IFS= read -r r; do
        [ -n "$r" ] || continue
        for p in "$r"/steamapps/compatdata/*/pfx; do
            [ -d "$p" ] && printf '%s\n' "$p"
        done
    done <<STEAM_EOF
$(steam_roots)
STEAM_EOF
    return 0
}

wine_prefix_candidates() {
    local h p
    while IFS= read -r h; do
        [ -n "$h" ] || continue
        p=$(derive_prefix "$h" || true)
        if [ -n "$p" ] && ! is_proton_prefix_path "$p"; then printf '%s\n' "$p"; fi
    done <<HINT_EOF
${HINT_PATHS:-}
HINT_EOF
    for p in "$HOME"/.wine "$HOME"/.wine-* "$HOME"/.wine64 "$HOME"/.wine32 \
             "$DEST/prefix" "$HOME/.local/share/mabi-patcher/prefix" \
             "$DATA_HOME/mabi-patcher/prefix"; do
        if [ -d "$p" ] && ! is_proton_prefix_path "$p"; then printf '%s\n' "$p"; fi
    done
    return 0
}

find_game_in_candidates() {  # find_game_in_candidates "<newline-separated prefixes>" -> "prefix|game" (first match)
    local list=$1 p g
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        [ -d "$p" ] || continue
        g=$(game_for_prefix "$p" || true)
        if [ -n "$g" ]; then
            printf '%s|%s\n' "$p" "$g"
            return 0
        fi
    done <<CAND_EOF
$list
CAND_EOF
    return 0
}

emit_proton() {  # emit_proton CATEGORY RUNNER_PATH -> "cat|version|isGE|path"
    local cat=$1 p=$2 base ver ge
    [ -x "$p" ] || return 0
    base="${p%/*}"; base="${base##*/}"
    ver=$(printf '%s' "$base" | awk 'match($0, /[0-9]+([.-][0-9]+)*/) { s = substr($0, RSTART, RLENGTH); gsub(/-/, ".", s); n = split(s, a, "."); printf "%d\n", a[1]*1000000 + (n > 1 ? a[2]*1000 : 0) + (n > 2 ? a[3] : 0); next } { print 0 }')
    case "$base" in
        *GE-Proton*|*ge-proton*) ge=1 ;;
        *) ge=0 ;;
    esac
    printf '%s|%s|%s|%s\n' "$cat" "$ver" "$ge" "$p"
}

list_protons() {
    local p r
    for p in "$DEST"/proton/*/proton; do emit_proton 0 "$p"; done
    while IFS= read -r r; do
        [ -n "$r" ] || continue
        for p in "$r"/compatibilitytools.d/*/proton; do emit_proton 0 "$p"; done
        for p in "$r"/steamapps/common/Proton*/proton; do emit_proton 1 "$p"; done
    done <<STEAM_EOF
$(steam_roots)
STEAM_EOF
    return 0
}

# Best Proton: custom/GE-Proton first, newest version first; stock Proton after.
pick_proton() {
    local sorted best line
    sorted=$(list_protons | sort -t'|' -k1,1n -k2,2nr -k3,3nr -k4,4)
    best=""
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if [ -z "$best" ]; then best=$line; fi
    done <<SORTED_EOF
$sorted
SORTED_EOF
    if [ -n "$best" ]; then printf '%s' "${best#*|*|*|}"; fi
    return 0
}

find_proton_in_dest() {
    local p
    for p in "$DEST"/proton/*/proton "$DEST"/proton/proton; do
        if [ -f "$p" ]; then
            chmod +x "$p" 2>/dev/null || true
            printf '%s' "$p"
            return 0
        fi
    done
    return 1
}

user_reg_has() {  # user_reg_has USER_REG DLL
    [ -f "$1" ] || return 1
    grep -qF "\"$2\"=\"native,builtin\"" "$1" 2>/dev/null
}

run_root() {
    if [ "$(id -u)" = 0 ]; then "$@"
    elif have sudo; then sudo "$@"
    else return 1; fi
}

install_system_wine() {
    local pm log rc
    if have apt-get; then pm=apt-get
    elif have dnf; then pm=dnf
    elif have pacman; then pm=pacman
    elif have zypper; then pm=zypper
    else
        say "no supported package manager (apt-get, dnf, pacman, zypper) found"
        return 1
    fi
    if [ "$(id -u)" != 0 ] && ! have sudo; then
        say "cannot install Wine: not root and sudo is not available"
        return 1
    fi
    log=$(make_log_file || true)
    if [ -z "$log" ]; then log=/dev/null; fi
    say "installing system Wine via $pm (this may take a few minutes)..."
    rc=0
    if [ "$pm" = apt-get ]; then
        run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y wine >>"$log" 2>&1 || rc=$?
        if [ "$rc" != 0 ]; then
            run_root env DEBIAN_FRONTEND=noninteractive apt-get update -qq >>"$log" 2>&1 || true
            run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y wine >>"$log" 2>&1 || rc=$?
        fi
    elif [ "$pm" = dnf ]; then
        run_root dnf install -y wine >>"$log" 2>&1 || rc=$?
    elif [ "$pm" = pacman ]; then
        run_root pacman -S --noconfirm wine >>"$log" 2>&1 || rc=$?
    else
        run_root zypper --non-interactive install wine >>"$log" 2>&1 || rc=$?
    fi
    if [ "$rc" != 0 ]; then
        say "Wine install via $pm failed (log: $log)"
        if [ "$log" != /dev/null ] && [ -f "$log" ]; then tail -n 5 "$log" 2>/dev/null | sed 's/^/    /'; fi
        return 1
    fi
    if [ "$log" != /dev/null ]; then rm -f "$log"; fi
    return 0
}

ensure_wine() {  # ensure_wine [fallback] -> 0 and sets WINE_BIN
    local mode_fallback="${1:-}" allow_install=0
    if [ -n "${WINE_BIN:-}" ] && [ -x "$WINE_BIN" ]; then return 0; fi
    if [ "$INSTALL_WINE" = 1 ]; then
        allow_install=1
    elif [ "$INSTALL_WINE" = auto ]; then
        if [ "$RUNNER" = wine ] || [ "$mode_fallback" = fallback ] || [ "${INTENT:-}" = wine ]; then allow_install=1; fi
    fi
    if [ "$allow_install" != 1 ]; then
        say "system Wine is not installed and auto-install is off (MABI_PATCHER_INSTALL_WINE=$INSTALL_WINE)"
        return 1
    fi
    if [ "$INSTALL_WINE" = auto ]; then
        if [ "$(id -u)" != 0 ] && ! { have sudo && sudo -n true >/dev/null 2>&1; }; then
            say "system Wine is missing and installing it needs an interactive sudo password; set MABI_PATCHER_INSTALL_WINE=1 to try anyway"
            return 1
        fi
    fi
    install_system_wine || return 1
    WINE_BIN=$(resolve_cmd wine || resolve_cmd wine64 || true)
    WINE_RAW="wine"
    if [ -z "$WINE_BIN" ]; then
        say "Wine was installed but no wine binary is on PATH"
        return 1
    fi
    return 0
}

ensure_proton_runner() {  # sets PROTON_RUNNER; downloads the GE-Proton tarball when needed
    local p url part partdir item
    if [ -n "${PROTON_RUNNER:-}" ] && [ -x "$PROTON_RUNNER" ]; then return 0; fi
    p=$(find_proton_in_dest || true)
    if [ -z "$p" ]; then
        url="${EXP_PURL:-$DEFAULT_PROTON_URL}"
        check_url_secure "MABI_PATCHER_PROTON_URL" "$url"
        say "no Proton build found; downloading GE-Proton 11-17 (~600 MB) from $url"
        part="$DEST/.proton-download.$$.tar.gz"
        TEMP_PROTON_TARBALL="$part"
        if ! fetch_file "$url" "$part" 1; then
            rm -f "$part"
            say "could not download Proton from $url"
            return 1
        fi
        if ! tar -tzf "$part" 2>/dev/null | grep -qE '/proton$'; then
            rm -f "$part"
            say "downloaded Proton archive has no */proton entry; refusing it"
            return 1
        fi
        partdir="$DEST/.proton-extract.$$"
        TEMP_PROTON_DIR="$partdir"
        rm -rf "$partdir"
        if ! mkdir -p "$partdir" || ! tar -xzf "$part" -C "$partdir" 2>/dev/null; then
            rm -rf "$partdir" "$part"
            say "could not extract the Proton archive"
            return 1
        fi
        rm -f "$part"
        if ! mkdir -p "$DEST/proton"; then rm -rf "$partdir"; say "could not create $DEST/proton"; return 1; fi
        for item in "$partdir"/*; do
            [ -e "$item" ] || continue
            if ! mv -f "$item" "$DEST/proton/"; then
                rm -rf "$partdir"
                say "could not move Proton files into $DEST/proton"
                return 1
            fi
        done
        rm -rf "$partdir"
        TEMP_PROTON_TARBALL=""
        TEMP_PROTON_DIR=""
        p=$(find_proton_in_dest || true)
        if [ -z "$p" ]; then
            say "Proton extracted but no */proton was found under $DEST/proton"
            return 1
        fi
    fi
    PROTON_RUNNER="$p"
    if [ -z "${PROTON_SOURCE:-}" ]; then PROTON_SOURCE="downloaded GE-Proton"; fi
    return 0
}

apply_overrides() {  # apply_overrides KIND RUNNER PREFIX COMPAT COMPAT_CLIENT
    local kind=$1 runner=$2 prefix=$3 compat=$4 cclient=$5
    local dll missing log attempt
    missing=""
    for dll in vcruntime140 vcruntime140_1 msvcp140 concrt140 dbghelp; do
        user_reg_has "$prefix/user.reg" "$dll" || missing="$missing $dll"
    done
    if [ -z "$missing" ]; then
        say "DLL overrides   already set (native,builtin)"
        return 0
    fi
    log=$(make_log_file || true)
    if [ -z "$log" ]; then log=/dev/null; fi
    attempt=0
    while [ "$attempt" -lt 2 ]; do
        for dll in $missing; do
            if [ "$kind" = wine ]; then
                WINEPREFIX="$prefix" WINEDEBUG=-all run_limit 90 "$runner" reg add 'HKCU\Software\Wine\DllOverrides' /v "$dll" /t REG_SZ /d 'native,builtin' /f >>"$log" 2>&1 || true
            else
                STEAM_COMPAT_DATA_PATH="$compat" STEAM_COMPAT_CLIENT_INSTALL_PATH="$cclient" WINEDEBUG=-all run_limit 90 "$runner" runinprefix reg add 'HKCU\Software\Wine\DllOverrides' /v "$dll" /t REG_SZ /d 'native,builtin' /f >>"$log" 2>&1 || true
            fi
        done
        sleep 1
        missing=""
        for dll in vcruntime140 vcruntime140_1 msvcp140 concrt140 dbghelp; do
            user_reg_has "$prefix/user.reg" "$dll" || missing="$missing $dll"
        done
        if [ -z "$missing" ]; then break; fi
        attempt=$((attempt + 1))
    done
    if [ -z "$missing" ]; then
        say "DLL overrides   native,builtin for: vcruntime140 vcruntime140_1 msvcp140 concrt140 dbghelp"
        if [ "$log" != /dev/null ]; then rm -f "$log"; fi
        return 0
    fi
    say "warning: DLL overrides missing for:$missing"
    if [ "$log" != /dev/null ] && [ -f "$log" ]; then say "      details: $log"; fi
    return 1
}

setup_wine_prefix() {  # setup_wine_prefix RUNNER PREFIX
    local runner=$1 prefix=$2 wb rdir pathlike
    mkdir -p "$prefix" || die "could not create Wine prefix directory: $prefix"
    if [ ! -f "$prefix/system.reg" ]; then
        say "initialising Wine prefix (first run can take a minute): $prefix"
        # Only a bare wine/wine64 runner (the name the user/app chose, no slash) may use PATH
        # wineboot. A path-like runner must have its own sibling wineboot, like the app's
        # ensure_wine_prefix does; never run a different Wine's wineboot on its prefix.
        pathlike=1
        case "${WINE_RAW:-}" in
            ''|*/*) pathlike=1 ;;
            *) pathlike=0 ;;
        esac
        wb=""
        rdir=$(dirname "$runner")
        if [ -x "$rdir/wineboot" ]; then wb="$rdir/wineboot"
        elif [ "$pathlike" = 0 ] && have wineboot; then wb=$(command -v wineboot)
        fi
        if [ -z "$wb" ]; then
            if [ "$pathlike" = 1 ]; then
                die "Wine prefix $prefix is not initialised and no wineboot was found next to $runner ($rdir/wineboot). Initialise it with that Wine's own wineboot or set WINEPREFIX to an existing prefix. (PATH wineboot is only used for a bare wine/wine64 runner.)"
            else
                die "Wine prefix $prefix is not initialised and no wineboot was found on PATH for bare runner '${WINE_RAW:-wine}'."
            fi
        fi
        WINEPREFIX="$prefix" WINEDLLOVERRIDES='mscoree,mshtml=' WINEDEBUG=-all run_limit 180 "$wb" --init >/dev/null 2>&1 || say "warning: wineboot --init exited non-zero; continuing"
    else
        say "Wine prefix already initialised: $prefix"
    fi
    apply_overrides wine "$runner" "$prefix" "" ""
}

setup_proton_prefix() {  # setup_proton_prefix RUNNER COMPAT COMPAT_CLIENT
    local runner=$1 compat=$2 cclient=$3 prefix
    prefix="$compat/pfx"
    mkdir -p "$compat" || die "could not create Proton compat directory: $compat"
    if [ ! -f "$prefix/system.reg" ]; then
        say "initialising Proton prefix (first run can take a minute): $prefix"
        STEAM_COMPAT_DATA_PATH="$compat" STEAM_COMPAT_CLIENT_INSTALL_PATH="$cclient" WINEDEBUG=-all run_limit 240 "$runner" run cmd /c exit >/dev/null 2>&1 || say "warning: Proton prefix initialisation exited non-zero; continuing"
    else
        say "Proton prefix already initialised: $prefix"
    fi
    apply_overrides proton "$runner" "$prefix" "$compat" "$cclient"
}

write_wine_env() {
    local dir tmp bak
    dir=$(dirname "$WINE_ENV_FILE")
    mkdir -p "$dir" || die "could not create $dir"
    tmp="$WINE_ENV_FILE.tmp.$$"
    TEMP_ENV_TMP="$tmp"
    {
        printf 'MABI_WINE=%s\n' "$(sq "$CFG_RUNNER")"
        printf 'MABI_WINE_KIND=%s\n' "$(sq "$CFG_KIND")"
        printf 'WINEPREFIX=%s\n' "$(sq "$CFG_PREFIX")"
        if [ "$CFG_KIND" = proton ]; then
            if [ -n "$CFG_COMPAT" ]; then
                printf 'STEAM_COMPAT_DATA_PATH=%s\n' "$(sq "$CFG_COMPAT")"
            fi
            printf 'STEAM_COMPAT_CLIENT_INSTALL_PATH=%s\n' "$(sq "$CFG_COMPAT_CLIENT_ENV")"
        fi
        printf 'MABI_WINE_EXE=%s\n' "$(sq "$HELPER_ENV_PATH")"
        printf 'MABI_GAME_PATH=%s\n' "$(sq "$CFG_GAME_PATH")"
    } > "$tmp" || { rm -f "$tmp"; die "could not write $tmp"; }
    chmod 600 "$tmp" 2>/dev/null || true
    if [ -f "$WINE_ENV_FILE" ]; then
        if cmp -s "$tmp" "$WINE_ENV_FILE"; then
            rm -f "$tmp"
            TEMP_ENV_TMP=""
            say "wine.env        unchanged ($WINE_ENV_FILE)"
            return 0
        fi
        bak="$WINE_ENV_FILE.bak-$(date +%s)"
        if [ -e "$bak" ]; then bak="$bak-$$"; fi
        if cp -p "$WINE_ENV_FILE" "$bak" 2>/dev/null; then
            say "backup          $bak"
        else
            say "warning: could not back up the existing wine.env to $bak"
        fi
    fi
    mv -f "$tmp" "$WINE_ENV_FILE" || { rm -f "$tmp"; die "could not write $WINE_ENV_FILE"; }
    TEMP_ENV_TMP=""
    say "wine.env        $WINE_ENV_FILE"
}

# ── Linux runner detection, prefix setup and wine.env ───────────────────────
setup_wine_setup() {
    local EV_RUNNER EV_KIND EV_PREFIX EV_COMPAT EV_CCLIENT EV_EXE EV_GAME EV_IS_WRAPPER
    local ENV_VALID CONFLICT ENV_MABI_RAW ENV_MABI_RUNNER ENV_RUNNER_KIND
    local INTENT CONSTRAINED PROTON_READY P_FOUND W_FOUND found ensured FROM_PROTON
    local GAME_PREFIX GAME_APPDATA ew ep resolved_runner EXP_KIND
    local RUNNER INSTALL_WINE
    local EXP_GAME EXP_PDIR EXP_PURL EXP_WINE EXP_PREFIX EXP_COMPAT EXP_CCLIENT EXP_HELPER FORCE_SETUP
    local PREFIX_CHOICE PROTON_IS_WRAPPER PROTON_SOURCE EW_RESOLVED
    local PROTON_LIST WINE_LIST CAND_PREFIX CAND_GAME HINT_PATHS

    RUNNER="${MABI_PATCHER_RUNNER:-auto}"
    case "$RUNNER" in
        auto|proton|wine) ;;
        *) die "MABI_PATCHER_RUNNER must be auto, proton or wine (got '$RUNNER')" ;;
    esac
    INSTALL_WINE="${MABI_PATCHER_INSTALL_WINE:-auto}"
    case "$INSTALL_WINE" in
        auto|0|1) ;;
        *) say "warning: MABI_PATCHER_INSTALL_WINE='$INSTALL_WINE' is not auto/0/1; using auto"; INSTALL_WINE=auto ;;
    esac
    EXP_GAME=$(expand_path "${MABI_PATCHER_GAME_PATH:-${MABI_GAME_PATH:-}}")
    EXP_PDIR=$(expand_path "${MABI_PATCHER_PROTON_DIR:-}")
    EXP_PURL="${MABI_PATCHER_PROTON_URL:-}"
    EXP_WINE=$(expand_path "${MABI_PATCHER_WINE:-}")
    EXP_PREFIX=$(expand_path "${MABI_PATCHER_PREFIX:-${WINEPREFIX:-}}")
    EXP_COMPAT=$(expand_path "${MABI_PATCHER_COMPAT:-${STEAM_COMPAT_DATA_PATH:-}}")
    EXP_CCLIENT=$(expand_path "${STEAM_COMPAT_CLIENT_INSTALL_PATH:-}")
    EXP_HELPER=$(expand_path "${MABI_WINE_EXE:-}")
    FORCE_SETUP="${MABI_PATCHER_FORCE_SETUP:-0}"
    HELPER_ENV_PATH="${EXP_HELPER:-$DEST/mabi-patcher.exe}"

    CFG_KIND=""; CFG_RUNNER=""; CFG_PREFIX=""; CFG_COMPAT=""
    CFG_COMPAT_CLIENT_ENV=""; CFG_COMPAT_CLIENT_RUN=""; CFG_GAME_PATH=""; CFG_SOURCE=""
    CFG_IS_WRAPPER=0
    HINT_PATHS=$(hint_game_paths || true)

    # Existing MABI_WINE / WINE environment (comes before an old wine.env).
    ENV_MABI_RAW=$(expand_path "${MABI_WINE:-}")
    ENV_MABI_RUNNER=""
    ENV_RUNNER_KIND=""
    if [ -n "$ENV_MABI_RAW" ]; then
        if [ -n "${MABI_WINE_KIND:-}" ]; then
            case "${MABI_WINE_KIND:-}" in
                proton|wine) ;;
                *) die "MABI_WINE_KIND must be proton or wine (got '${MABI_WINE_KIND:-}')" ;;
            esac
        fi
        ENV_MABI_RUNNER=$(resolve_cmd "$ENV_MABI_RAW" || true)
        [ -n "$ENV_MABI_RUNNER" ] || die "MABI_WINE is not an executable: $ENV_MABI_RAW"
        ENV_RUNNER_KIND=$(runner_kind_for "$ENV_MABI_RAW" "${MABI_WINE_KIND:-}")
    elif [ -n "${WINE:-}" ]; then
        ENV_MABI_RAW=$(expand_path "${WINE:-}")
        ENV_MABI_RUNNER=$(resolve_cmd "$ENV_MABI_RAW" || true)
        [ -n "$ENV_MABI_RUNNER" ] || die "WINE is not an executable: ${WINE:-}"
        ENV_RUNNER_KIND=$(runner_kind_for "$ENV_MABI_RAW" "")
    fi

    # Resolve runner names once. Proton scripts and proton-* wrappers count as Proton, like
    # the app's classify_runner does; wrappers own their prefix setup.
    WINE_BIN=""
    EW_RESOLVED=""
    PROTON_RUNNER=""
    PROTON_NEEDS_DOWNLOAD=0
    PROTON_SOURCE=""
    PROTON_IS_WRAPPER=0
    if [ -n "$EXP_PDIR" ]; then
        PROTON_RUNNER=$(proton_runner_from_dir "$EXP_PDIR" || true)
        [ -n "$PROTON_RUNNER" ] || die "no executable proton found in MABI_PATCHER_PROTON_DIR=$EXP_PDIR (expected $EXP_PDIR/proton)"
        PROTON_SOURCE="MABI_PATCHER_PROTON_DIR"
    elif [ -n "$EXP_PURL" ]; then
        PROTON_RUNNER=$(find_proton_in_dest || true)
        if [ -n "$PROTON_RUNNER" ]; then
            PROTON_SOURCE="existing $DEST/proton"
        else
            PROTON_NEEDS_DOWNLOAD=1
            PROTON_SOURCE="MABI_PATCHER_PROTON_URL"
        fi
    fi
    if [ -n "$EXP_WINE" ]; then
        EW_RESOLVED=$(resolve_cmd "$EXP_WINE" || true)
        [ -n "$EW_RESOLVED" ] || die "MABI_PATCHER_WINE is not an executable: $EXP_WINE"
        if is_proton_like_runner "$EXP_WINE"; then
            if [ -z "$PROTON_RUNNER" ] && [ "$PROTON_NEEDS_DOWNLOAD" = 0 ]; then
                PROTON_RUNNER="$EW_RESOLVED"
                PROTON_SOURCE="MABI_PATCHER_WINE"
                if ! is_direct_proton_runner "$EW_RESOLVED"; then PROTON_IS_WRAPPER=1; fi
            fi
        else
            WINE_BIN="$EW_RESOLVED"
            WINE_RAW="$EXP_WINE"
        fi
    fi
    if [ -n "$ENV_MABI_RUNNER" ] && [ "$ENV_RUNNER_KIND" = proton ]; then
        if [ -z "$PROTON_RUNNER" ] && [ "$PROTON_NEEDS_DOWNLOAD" = 0 ]; then
            PROTON_RUNNER="$ENV_MABI_RUNNER"
            PROTON_SOURCE="MABI_WINE environment"
            if ! is_direct_proton_runner "$ENV_MABI_RUNNER"; then PROTON_IS_WRAPPER=1; fi
        fi
    fi
    if [ -z "$PROTON_RUNNER" ] && [ "$PROTON_NEEDS_DOWNLOAD" = 0 ] && [ -z "$PROTON_SOURCE" ]; then
        PROTON_RUNNER=$(pick_proton || true)
        if [ -n "$PROTON_RUNNER" ]; then PROTON_SOURCE="auto-detected Proton"; fi
    fi
    if [ -z "$WINE_BIN" ] && [ -n "$ENV_MABI_RUNNER" ] && [ "$ENV_RUNNER_KIND" = wine ]; then
        WINE_BIN="$ENV_MABI_RUNNER"
        WINE_RAW="$ENV_MABI_RAW"
    fi
    if [ -z "$WINE_BIN" ]; then
        WINE_BIN=$(resolve_cmd wine || resolve_cmd wine64 || true)
        if [ -n "$WINE_BIN" ]; then
            case "$WINE_BIN" in
                */wine64) WINE_RAW="wine64" ;;
                *) WINE_RAW="wine" ;;
            esac
        fi
    fi
    PROTON_READY=0
    if [ -n "$PROTON_RUNNER" ] || [ "$PROTON_NEEDS_DOWNLOAD" = 1 ]; then PROTON_READY=1; fi

    CONSTRAINED=0
    if [ -n "$EXP_PREFIX" ] || [ -n "$EXP_COMPAT" ] || [ -n "$EXP_GAME" ]; then CONSTRAINED=1; fi
    PREFIX_CHOICE=""
    if [ -n "$EXP_PREFIX" ]; then
        PREFIX_CHOICE="$EXP_PREFIX"
    elif [ -n "$EXP_COMPAT" ]; then
        PREFIX_CHOICE="$EXP_COMPAT/pfx"
    elif [ -n "$EXP_GAME" ]; then
        PREFIX_CHOICE=$(derive_prefix "$EXP_GAME" || true)
    fi
    PROTON_LIST=$(proton_prefix_candidates)
    WINE_LIST=$(wine_prefix_candidates)

    # Reuse an existing wine.env when its paths still exist and nothing conflicts.
    REUSE=0
    EV_RUNNER=""; EV_KIND=""; EV_PREFIX=""; EV_COMPAT=""; EV_CCLIENT=""; EV_EXE=""; EV_GAME=""; EV_IS_WRAPPER=0
    if [ -f "$WINE_ENV_FILE" ] && [ "$FORCE_SETUP" != 1 ]; then
        EV_RUNNER=$(expand_path "$(env_value "$WINE_ENV_FILE" MABI_WINE || true)")
        EV_KIND=$(env_value "$WINE_ENV_FILE" MABI_WINE_KIND || true)
        EV_PREFIX=$(expand_path "$(env_value "$WINE_ENV_FILE" WINEPREFIX || true)")
        EV_COMPAT=$(expand_path "$(env_value "$WINE_ENV_FILE" STEAM_COMPAT_DATA_PATH || true)")
        EV_CCLIENT=$(expand_path "$(env_value "$WINE_ENV_FILE" STEAM_COMPAT_CLIENT_INSTALL_PATH || true)")
        EV_EXE=$(expand_path "$(env_value "$WINE_ENV_FILE" MABI_WINE_EXE || true)")
        EV_GAME=$(expand_path "$(env_value "$WINE_ENV_FILE" MABI_GAME_PATH || true)")
        if [ -n "$EV_RUNNER" ]; then
            EV_RUNNER=$(expand_path "$EV_RUNNER")
            EV_KIND=$(runner_kind_for "$EV_RUNNER" "$EV_KIND")
            if [ "$EV_KIND" = proton ] && ! is_direct_proton_runner "$EV_RUNNER"; then EV_IS_WRAPPER=1; fi
        fi
        ENV_VALID=0
        case "$EV_KIND" in
            wine|proton)
                if [ -n "$EV_RUNNER" ] && [ -x "$EV_RUNNER" ] && [ -n "$EV_PREFIX" ] && [ -d "$EV_PREFIX" ]; then
                    if [ "$EV_KIND" = wine ]; then
                        ENV_VALID=1
                    elif [ -n "$EV_COMPAT" ]; then
                        if [ -d "$EV_COMPAT" ]; then ENV_VALID=1; fi
                    elif [ "$EV_IS_WRAPPER" = 1 ]; then
                        ENV_VALID=1
                    fi
                fi ;;
        esac
        if [ "$ENV_VALID" = 1 ]; then
            CONFLICT=0
            EXP_KIND=""
            if [ "$RUNNER" = proton ]; then
                EXP_KIND=proton
            elif [ "$RUNNER" = wine ]; then
                if [ -n "$EXP_WINE" ] && is_proton_like_runner "$EXP_WINE"; then EXP_KIND=proton
                elif [ -n "$ENV_MABI_RUNNER" ] && [ "$ENV_RUNNER_KIND" = proton ]; then EXP_KIND=proton
                else EXP_KIND=wine; fi
            elif [ -n "$EXP_PDIR" ] || [ -n "$EXP_PURL" ] || [ -n "$EXP_COMPAT" ]; then
                EXP_KIND=proton
            elif [ -n "$EXP_WINE" ]; then
                if is_proton_like_runner "$EXP_WINE"; then EXP_KIND=proton; else EXP_KIND=wine; fi
            elif [ -n "$ENV_MABI_RUNNER" ]; then
                EXP_KIND="$ENV_RUNNER_KIND"
            fi
            if [ -n "$EXP_KIND" ] && [ "$EXP_KIND" != "$EV_KIND" ]; then CONFLICT=1; fi
            if [ -n "$EXP_WINE" ]; then
                if is_proton_like_runner "$EXP_WINE"; then
                    if [ "$EV_KIND" != proton ] || [ "$EW_RESOLVED" != "$EV_RUNNER" ]; then CONFLICT=1; fi
                else
                    if [ "$EV_KIND" != wine ] || [ "$EW_RESOLVED" != "$EV_RUNNER" ]; then CONFLICT=1; fi
                fi
            fi
            if [ -n "$EXP_PDIR" ]; then
                ep=$(proton_runner_from_dir "$EXP_PDIR" || true)
                if [ -z "$ep" ] || [ "$EV_KIND" != proton ] || [ "$ep" != "$EV_RUNNER" ]; then CONFLICT=1; fi
            fi
            if [ -n "$EXP_PURL" ]; then
                if [ "$EV_KIND" != proton ]; then CONFLICT=1; fi
                case "$EV_RUNNER" in "$DEST"/proton/*) ;; *) CONFLICT=1 ;; esac
            fi
            if [ -n "$EXP_PREFIX" ] && [ "$EXP_PREFIX" != "$EV_PREFIX" ]; then CONFLICT=1; fi
            if [ -n "$EXP_COMPAT" ]; then
                if [ "$EV_KIND" != proton ] || [ "$EXP_COMPAT" != "$EV_COMPAT" ]; then CONFLICT=1; fi
            fi
            if [ -n "$ENV_MABI_RUNNER" ]; then
                if [ "$ENV_RUNNER_KIND" != "$EV_KIND" ] || [ "$ENV_MABI_RUNNER" != "$EV_RUNNER" ]; then CONFLICT=1; fi
            fi
            if [ "$CONFLICT" = 0 ]; then
                REUSE=1
                CFG_KIND="$EV_KIND"; CFG_RUNNER="$EV_RUNNER"; CFG_PREFIX="$EV_PREFIX"; CFG_COMPAT="$EV_COMPAT"
                CFG_COMPAT_CLIENT_ENV="$EV_CCLIENT"; CFG_IS_WRAPPER="$EV_IS_WRAPPER"
                if [ "$EV_KIND" = wine ]; then WINE_RAW="$EV_RUNNER"; fi
                if [ -n "$EXP_GAME" ]; then
                    CFG_GAME_PATH="$EXP_GAME"
                elif [ -n "$EV_GAME" ] && [ -d "$EV_GAME" ] && { [ "$CONSTRAINED" != 1 ] || path_under "$EV_GAME" "$CFG_PREFIX"; }; then
                    CFG_GAME_PATH="$EV_GAME"
                else
                    CFG_GAME_PATH=$(game_for_prefix "$CFG_PREFIX" || true)
                    if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                fi
                CFG_SOURCE="reusing existing $WINE_ENV_FILE"
            fi
        fi
    fi

    if [ "$REUSE" != 1 ]; then
        INTENT=""
        if [ "$RUNNER" = proton ]; then
            INTENT=proton
        elif [ "$RUNNER" = wine ]; then
            if [ -n "$EXP_PDIR" ] || [ -n "$EXP_PURL" ] || [ -n "$EXP_COMPAT" ]; then
                die "Proton options (MABI_PATCHER_PROTON_DIR/PROTON_URL/COMPAT) cannot be combined with MABI_PATCHER_RUNNER=wine"
            fi
            if [ -n "$EXP_WINE" ] && is_proton_like_runner "$EXP_WINE"; then
                say "note: MABI_PATCHER_WINE is a Proton script/wrapper; treating it as Proton (matches the app)"
                INTENT=proton
            elif [ -n "$ENV_MABI_RUNNER" ] && [ "$ENV_RUNNER_KIND" = proton ]; then
                say "note: MABI_WINE is a Proton script/wrapper; treating it as Proton (matches the app)"
                INTENT=proton
            else
                INTENT=wine
            fi
        else
            if [ -n "$EXP_PDIR" ] || [ -n "$EXP_PURL" ] || [ -n "$EXP_COMPAT" ]; then
                INTENT=proton
            elif [ -n "$EXP_WINE" ]; then
                if is_proton_like_runner "$EXP_WINE"; then INTENT=proton; else INTENT=wine; fi
            elif [ -n "$ENV_MABI_RUNNER" ]; then
                INTENT="$ENV_RUNNER_KIND"
            elif [ -n "$EXP_PREFIX" ]; then
                if is_proton_prefix_path "$EXP_PREFIX" && [ "$PROTON_READY" = 1 ]; then INTENT=proton; else INTENT=wine; fi
            fi
        fi
        if [ "$INTENT" = proton ] && [ -n "$EXP_WINE" ] && ! is_proton_like_runner "$EXP_WINE"; then
            die "MABI_PATCHER_WINE (a Wine binary) cannot be combined with Proton options/runner"
        fi
        if [ -z "$INTENT" ] && [ "$CONSTRAINED" = 1 ]; then
            if [ -n "$PREFIX_CHOICE" ] && is_proton_prefix_path "$PREFIX_CHOICE" && [ "$PROTON_READY" = 1 ]; then
                INTENT=proton
            elif [ -n "$WINE_BIN" ]; then
                INTENT=wine
            elif [ "$PROTON_READY" = 1 ]; then
                INTENT=proton
            else
                INTENT=wine
            fi
        fi
        FROM_PROTON=0

        # ── Proton requested ──
        if [ "$INTENT" = proton ]; then
            if [ -z "$PROTON_RUNNER" ]; then
                if ! ensure_proton_runner; then
                    say "could not obtain Proton; falling back to system Wine"
                    INTENT=wine
                    FROM_PROTON=1
                fi
            fi
            if [ "$INTENT" = proton ]; then
                CFG_KIND=proton
                CFG_RUNNER="$PROTON_RUNNER"
                CFG_IS_WRAPPER="$PROTON_IS_WRAPPER"
                if [ "$CONSTRAINED" = 1 ]; then
                    if [ "$CFG_IS_WRAPPER" = 1 ]; then
                        if [ -n "$EXP_COMPAT" ]; then
                            CFG_COMPAT="$EXP_COMPAT"
                            if [ -n "$EXP_PREFIX" ]; then
                                case "$EXP_PREFIX" in
                                    "$CFG_COMPAT/pfx") CFG_PREFIX="$EXP_PREFIX" ;;
                                    "$CFG_COMPAT") CFG_PREFIX="$CFG_COMPAT/pfx" ;;
                                    *) die "MABI_PATCHER_PREFIX ($EXP_PREFIX) must be <MABI_PATCHER_COMPAT>/pfx for Proton" ;;
                                esac
                            else
                                CFG_PREFIX="$CFG_COMPAT/pfx"
                            fi
                        elif [ -n "$EXP_PREFIX" ]; then
                            CFG_PREFIX="$EXP_PREFIX"
                            CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true)
                        elif [ -n "$PREFIX_CHOICE" ]; then
                            CFG_PREFIX="$PREFIX_CHOICE"
                            CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true)
                        else
                            CFG_COMPAT="$DEST/proton-compat"
                            CFG_PREFIX="$CFG_COMPAT/pfx"
                        fi
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH=$(game_for_prefix "$CFG_PREFIX" || true); fi
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                        CFG_SOURCE="Proton wrapper ($PROTON_SOURCE), explicit paths"
                    else
                        if [ -n "$EXP_COMPAT" ]; then
                            CFG_COMPAT="$EXP_COMPAT"
                            if [ -n "$EXP_PREFIX" ]; then
                                if [ "$EXP_PREFIX" = "$CFG_COMPAT/pfx" ]; then
                                    CFG_PREFIX="$EXP_PREFIX"
                                elif [ "$EXP_PREFIX" = "$CFG_COMPAT" ]; then
                                    CFG_PREFIX="$CFG_COMPAT/pfx"
                                else
                                    die "MABI_PATCHER_PREFIX ($EXP_PREFIX) must be <MABI_PATCHER_COMPAT>/pfx for Proton"
                                fi
                            else
                                CFG_PREFIX="$CFG_COMPAT/pfx"
                            fi
                        elif [ -n "$EXP_PREFIX" ]; then
                            case "$EXP_PREFIX" in
                                */pfx)
                                    CFG_PREFIX="$EXP_PREFIX"
                                    CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true) ;;
                                *)
                                    die "For Proton, MABI_PATCHER_PREFIX/WINEPREFIX must end in /pfx (or set MABI_PATCHER_COMPAT): $EXP_PREFIX" ;;
                            esac
                        elif [ -n "$PREFIX_CHOICE" ] && is_proton_prefix_path "$PREFIX_CHOICE"; then
                            CFG_PREFIX="$PREFIX_CHOICE"
                            CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true)
                            if [ -z "$CFG_COMPAT" ]; then
                                CFG_COMPAT="$DEST/proton-compat"
                                CFG_PREFIX="$CFG_COMPAT/pfx"
                            fi
                        else
                            CFG_COMPAT="$DEST/proton-compat"
                            CFG_PREFIX="$CFG_COMPAT/pfx"
                        fi
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH=$(game_for_prefix "$CFG_PREFIX" || true); fi
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                        CFG_SOURCE="Proton ($PROTON_SOURCE), explicit paths"
                    fi
                else
                    GAME_PREFIX=""; GAME_APPDATA=""
                    found=$(find_game_in_candidates "$PROTON_LIST")
                    if [ -n "$found" ]; then
                        GAME_PREFIX="${found%%|*}"
                        GAME_APPDATA="${found#*|}"
                    fi
                    if [ -z "$GAME_APPDATA" ]; then
                        found=$(find_game_in_candidates "$WINE_LIST")
                        if [ -n "$found" ]; then
                            GAME_PREFIX="${found%%|*}"
                            GAME_APPDATA="${found#*|}"
                        fi
                    fi
                    if [ "$CFG_IS_WRAPPER" = 1 ]; then
                        if [ -n "$GAME_PREFIX" ]; then
                            CFG_PREFIX="$GAME_PREFIX"
                            CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true)
                            CFG_GAME_PATH="$EXP_GAME"
                            if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$GAME_APPDATA"; fi
                            CFG_SOURCE="existing game in prefix (Proton wrapper: $PROTON_SOURCE)"
                        else
                            CFG_COMPAT="$DEST/proton-compat"
                            CFG_PREFIX="$CFG_COMPAT/pfx"
                            CFG_GAME_PATH="$EXP_GAME"
                            if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                            CFG_SOURCE="fresh Proton wrapper ($PROTON_SOURCE)"
                        fi
                    elif [ -n "$GAME_PREFIX" ] && is_proton_prefix_path "$GAME_PREFIX"; then
                        CFG_PREFIX="$GAME_PREFIX"
                        CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true)
                        if [ -z "$CFG_COMPAT" ]; then
                            CFG_COMPAT="$DEST/proton-compat"
                            CFG_PREFIX="$CFG_COMPAT/pfx"
                        fi
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$GAME_APPDATA"; fi
                        CFG_SOURCE="existing game in Proton prefix ($PROTON_SOURCE)"
                    else
                        CFG_COMPAT="$DEST/proton-compat"
                        CFG_PREFIX="$CFG_COMPAT/pfx"
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$GAME_APPDATA"; fi
                        if [ -n "$GAME_APPDATA" ]; then
                            CFG_SOURCE="Proton with dedicated compat ($PROTON_SOURCE); existing game at $GAME_APPDATA"
                        else
                            CFG_SOURCE="fresh Proton ($PROTON_SOURCE)"
                        fi
                    fi
                    if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                fi
            fi
        fi

        # ── Wine requested (or Proton fallback) ──
        if [ "$INTENT" = wine ]; then
            if [ -z "$WINE_BIN" ]; then
                ensure_wine fallback || true
            fi
            if [ -z "$WINE_BIN" ]; then
                die "system Wine is not installed and could not be installed. Install Wine (e.g. apt install wine), set MABI_PATCHER_WINE=<wine>, or use Proton (unset MABI_PATCHER_RUNNER=wine)."
            fi
            CFG_KIND=wine
            CFG_RUNNER="$WINE_BIN"
            if [ "$CONSTRAINED" = 1 ]; then
                if [ -n "$EXP_PREFIX" ]; then
                    CFG_PREFIX="$EXP_PREFIX"
                elif [ -n "$PREFIX_CHOICE" ]; then
                    CFG_PREFIX="$PREFIX_CHOICE"
                else
                    CFG_PREFIX="$DEST/prefix"
                fi
                if is_proton_prefix_path "$CFG_PREFIX"; then
                    say "note: $CFG_PREFIX is a Proton/compat prefix; system Wine must not use it, using $DEST/prefix instead (game stays where it is via Z:)"
                    CFG_PREFIX="$DEST/prefix"
                fi
                CFG_GAME_PATH="$EXP_GAME"
                if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH=$(game_for_prefix "$CFG_PREFIX" || true); fi
                if [ -z "$CFG_GAME_PATH" ] && [ -n "$PREFIX_CHOICE" ] && is_proton_prefix_path "$PREFIX_CHOICE"; then
                    CFG_GAME_PATH=$(game_for_prefix "$PREFIX_CHOICE" || true)
                fi
                if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                CFG_SOURCE="Wine ($WINE_BIN), explicit paths"
            else
                found=$(find_game_in_candidates "$WINE_LIST")
                if [ -n "$found" ]; then
                    CFG_PREFIX="${found%%|*}"
                    CFG_GAME_PATH="${found#*|}"
                    CFG_SOURCE="existing game in Wine prefix ($WINE_BIN)"
                else
                    found=$(find_game_in_candidates "$PROTON_LIST")
                    if [ -n "$found" ]; then
                        CFG_PREFIX="$DEST/prefix"
                        CFG_GAME_PATH="${found#*|}"
                        CFG_SOURCE="existing game in Proton prefix (Z:); dedicated Wine prefix ($WINE_BIN)"
                        say "note: game is inside a Proton prefix; using dedicated Wine prefix $CFG_PREFIX and keeping the game path via Z:"
                    else
                        CFG_PREFIX="$DEST/prefix"
                        CFG_SOURCE="fresh Wine prefix ($WINE_BIN)"
                    fi
                fi
                if [ -n "$EXP_GAME" ]; then CFG_GAME_PATH="$EXP_GAME"; fi
                if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
            fi
        fi

        # ── Auto: no explicit runner, choose from what exists ──
        if [ -z "$INTENT" ]; then
            P_FOUND=$(find_game_in_candidates "$PROTON_LIST")
            W_FOUND=$(find_game_in_candidates "$WINE_LIST")

            # 1) Existing game in a Proton prefix and Proton is usable.
            if [ -n "$P_FOUND" ] && [ "$PROTON_READY" = 1 ]; then
                ensured=0
                if [ -n "$PROTON_RUNNER" ]; then ensured=1
                elif ensure_proton_runner; then ensured=1; fi
                if [ "$ensured" = 1 ]; then
                    CFG_KIND=proton
                    CFG_RUNNER="$PROTON_RUNNER"
                    CFG_IS_WRAPPER="$PROTON_IS_WRAPPER"
                    CAND_PREFIX="${P_FOUND%%|*}"
                    CAND_GAME="${P_FOUND#*|}"
                    if [ "$CFG_IS_WRAPPER" = 1 ]; then
                        CFG_PREFIX="$CAND_PREFIX"
                        CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true)
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                        CFG_SOURCE="existing game in prefix (Proton wrapper: $PROTON_SOURCE)"
                    else
                        CFG_PREFIX="$CAND_PREFIX"
                        CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true)
                        if [ -z "$CFG_COMPAT" ]; then
                            CFG_COMPAT="$DEST/proton-compat"
                            CFG_PREFIX="$CFG_COMPAT/pfx"
                        fi
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                        CFG_SOURCE="existing game in Proton prefix ($PROTON_SOURCE)"
                    fi
                fi
            fi

            # 2) Existing game in a Wine-safe prefix.
            if [ -z "$CFG_KIND" ] && [ -n "$W_FOUND" ]; then
                CAND_PREFIX="${W_FOUND%%|*}"
                CAND_GAME="${W_FOUND#*|}"
                if [ -n "$WINE_BIN" ]; then
                    CFG_KIND=wine; CFG_RUNNER="$WINE_BIN"; CFG_PREFIX="$CAND_PREFIX"
                    CFG_GAME_PATH="$EXP_GAME"
                    if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                    CFG_SOURCE="existing game in Wine prefix ($WINE_BIN)"
                elif [ "$PROTON_READY" = 1 ]; then
                    ensured=0
                    if [ -n "$PROTON_RUNNER" ]; then ensured=1
                    elif ensure_proton_runner; then ensured=1; fi
                    if [ "$ensured" = 1 ]; then
                        CFG_KIND=proton; CFG_RUNNER="$PROTON_RUNNER"; CFG_IS_WRAPPER="$PROTON_IS_WRAPPER"
                        CFG_COMPAT="$DEST/proton-compat"; CFG_PREFIX="$CFG_COMPAT/pfx"
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                        CFG_SOURCE="Proton with dedicated compat ($PROTON_SOURCE); existing game at $CAND_GAME"
                    fi
                fi
                if [ -z "$CFG_KIND" ] && [ "$INSTALL_WINE" = 1 ]; then
                    if ensure_wine; then
                        CFG_KIND=wine; CFG_RUNNER="$WINE_BIN"; CFG_PREFIX="$CAND_PREFIX"
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                        CFG_SOURCE="existing game in Wine prefix ($WINE_BIN)"
                    fi
                fi
                if [ -z "$CFG_KIND" ]; then
                    if ensure_proton_runner; then
                        CFG_KIND=proton; CFG_RUNNER="$PROTON_RUNNER"; CFG_IS_WRAPPER="$PROTON_IS_WRAPPER"
                        CFG_COMPAT="$DEST/proton-compat"; CFG_PREFIX="$CFG_COMPAT/pfx"
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                        CFG_SOURCE="Proton with dedicated compat ($PROTON_SOURCE); existing game at $CAND_GAME"
                    fi
                fi
                if [ -z "$CFG_KIND" ]; then
                    if ensure_wine fallback; then
                        CFG_KIND=wine; CFG_RUNNER="$WINE_BIN"; CFG_PREFIX="$CAND_PREFIX"
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                        CFG_SOURCE="existing game in Wine prefix ($WINE_BIN); Proton unavailable"
                    fi
                fi
            fi

            # 3) Only game is inside a Proton prefix and no Proton is usable: never hand the
            #    pfx to system Wine; use a dedicated Wine prefix and keep the game via Z:.
            if [ -z "$CFG_KIND" ] && [ -n "$P_FOUND" ]; then
                CAND_GAME="${P_FOUND#*|}"
                if [ -n "$WINE_BIN" ]; then
                    CFG_KIND=wine; CFG_RUNNER="$WINE_BIN"; CFG_PREFIX="$DEST/prefix"
                    CFG_GAME_PATH="$EXP_GAME"
                    if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                    CFG_SOURCE="existing game in Proton prefix (Z:); dedicated Wine prefix ($WINE_BIN)"
                    say "note: game is inside a Proton prefix and no Proton is available; using dedicated Wine prefix $CFG_PREFIX and keeping the game path via Z:"
                elif [ "$INSTALL_WINE" = 1 ] && ensure_wine; then
                    CFG_KIND=wine; CFG_RUNNER="$WINE_BIN"; CFG_PREFIX="$DEST/prefix"
                    CFG_GAME_PATH="$EXP_GAME"
                    if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                    CFG_SOURCE="existing game in Proton prefix (Z:); dedicated Wine prefix ($WINE_BIN)"
                elif ensure_proton_runner; then
                    CFG_KIND=proton; CFG_RUNNER="$PROTON_RUNNER"; CFG_IS_WRAPPER="$PROTON_IS_WRAPPER"
                    CFG_PREFIX="${P_FOUND%%|*}"
                    CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true)
                    if [ -z "$CFG_COMPAT" ]; then
                        CFG_COMPAT="$DEST/proton-compat"
                        CFG_PREFIX="$CFG_COMPAT/pfx"
                    fi
                    CFG_GAME_PATH="$EXP_GAME"
                    if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                    CFG_SOURCE="existing game in Proton prefix ($PROTON_SOURCE); Proton downloaded"
                elif ensure_wine fallback; then
                    CFG_KIND=wine; CFG_RUNNER="$WINE_BIN"; CFG_PREFIX="$DEST/prefix"
                    CFG_GAME_PATH="$EXP_GAME"
                    if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CAND_GAME"; fi
                    CFG_SOURCE="existing game in Proton prefix (Z:); dedicated Wine prefix ($WINE_BIN); Proton unavailable"
                fi
            fi

            # 4) No game anywhere: fresh setup.
            if [ -z "$CFG_KIND" ] && [ -z "$P_FOUND" ] && [ -z "$W_FOUND" ]; then
                if [ "$PROTON_READY" = 1 ]; then
                    ensured=0
                    if [ -n "$PROTON_RUNNER" ]; then ensured=1
                    elif ensure_proton_runner; then ensured=1; fi
                    if [ "$ensured" = 1 ]; then
                        CFG_KIND=proton; CFG_RUNNER="$PROTON_RUNNER"; CFG_IS_WRAPPER="$PROTON_IS_WRAPPER"
                        CFG_COMPAT="$DEST/proton-compat"; CFG_PREFIX="$CFG_COMPAT/pfx"
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                        if [ "$CFG_IS_WRAPPER" = 1 ]; then CFG_SOURCE="fresh Proton wrapper ($PROTON_SOURCE)"; else CFG_SOURCE="fresh Proton ($PROTON_SOURCE)"; fi
                    fi
                fi
                if [ -z "$CFG_KIND" ] && [ -n "$WINE_BIN" ]; then
                    CFG_KIND=wine; CFG_RUNNER="$WINE_BIN"; CFG_PREFIX="$DEST/prefix"
                    CFG_GAME_PATH="$EXP_GAME"
                    if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                    CFG_SOURCE="fresh Wine prefix ($WINE_BIN)"
                fi
                if [ -z "$CFG_KIND" ] && [ "$INSTALL_WINE" = 1 ]; then
                    if ensure_wine; then
                        CFG_KIND=wine; CFG_RUNNER="$WINE_BIN"; CFG_PREFIX="$DEST/prefix"
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                        CFG_SOURCE="fresh Wine prefix ($WINE_BIN)"
                    fi
                fi
                if [ -z "$CFG_KIND" ]; then
                    if ensure_proton_runner; then
                        CFG_KIND=proton; CFG_RUNNER="$PROTON_RUNNER"; CFG_IS_WRAPPER="$PROTON_IS_WRAPPER"
                        CFG_COMPAT="$DEST/proton-compat"; CFG_PREFIX="$CFG_COMPAT/pfx"
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                        if [ "$CFG_IS_WRAPPER" = 1 ]; then CFG_SOURCE="fresh Proton wrapper ($PROTON_SOURCE)"; else CFG_SOURCE="fresh Proton ($PROTON_SOURCE)"; fi
                    fi
                fi
                if [ -z "$CFG_KIND" ]; then
                    if ensure_wine fallback; then
                        CFG_KIND=wine; CFG_RUNNER="$WINE_BIN"; CFG_PREFIX="$DEST/prefix"
                        CFG_GAME_PATH="$EXP_GAME"
                        if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
                        CFG_SOURCE="fresh Wine prefix ($WINE_BIN); Proton unavailable"
                    fi
                fi
            fi

            if [ -z "$CFG_KIND" ]; then
                die "could not find or install Wine or Proton. Install Wine (e.g. apt install wine), set MABI_PATCHER_PROTON_DIR to an existing GE-Proton, or set MABI_PATCHER_INSTALL_WINE=1."
            fi
        fi
    fi

    # ── Finalise the chosen configuration ──
    if [ -z "$CFG_KIND" ]; then die "internal error: no runner configuration"; fi
    if [ "$CFG_KIND" = proton ]; then
        if [ -n "$CFG_RUNNER" ] && ! is_direct_proton_runner "$CFG_RUNNER"; then CFG_IS_WRAPPER=1; fi
        if [ -z "$CFG_PREFIX" ]; then
            if [ -n "$CFG_COMPAT" ]; then CFG_PREFIX="$CFG_COMPAT/pfx"; else CFG_PREFIX="$DEST/proton-compat/pfx"; fi
        fi
        if [ -z "$CFG_COMPAT" ]; then CFG_COMPAT=$(compat_for_prefix "$CFG_PREFIX" || true); fi
        if [ "$CFG_IS_WRAPPER" != 1 ] && [ -z "$CFG_COMPAT" ]; then
            CFG_COMPAT="$DEST/proton-compat"
            CFG_PREFIX="$CFG_COMPAT/pfx"
        fi
        if [ -n "$EXP_CCLIENT" ]; then
            CFG_COMPAT_CLIENT_ENV="$EXP_CCLIENT"
        elif [ -n "$CFG_COMPAT_CLIENT_ENV" ] && [ -d "$CFG_COMPAT_CLIENT_ENV" ]; then
            :
        else
            CFG_COMPAT_CLIENT_ENV=$(compat_client_for "$CFG_PREFIX" || true)
            if [ -z "$CFG_COMPAT_CLIENT_ENV" ]; then CFG_COMPAT_CLIENT_ENV="$HOME/.steam/root"; fi
        fi
        CFG_COMPAT_CLIENT_RUN="$CFG_COMPAT_CLIENT_ENV"
    else
        CFG_COMPAT=""; CFG_COMPAT_CLIENT_ENV=""; CFG_COMPAT_CLIENT_RUN=""
        if [ -z "$CFG_PREFIX" ]; then CFG_PREFIX="$DEST/prefix"; fi
    fi
    if [ -z "$CFG_GAME_PATH" ]; then CFG_GAME_PATH="$CFG_PREFIX/drive_c/Nexon/Library/mabinogi/appdata"; fi
    if [ -z "$CFG_SOURCE" ]; then CFG_SOURCE="existing configuration"; fi
    mkdir -p "$CFG_GAME_PATH" || die "could not create game folder: $CFG_GAME_PATH"

    if [ "$CFG_KIND" = wine ]; then
        if [ -z "${WINE_RAW:-}" ]; then WINE_RAW="$CFG_RUNNER"; fi
        setup_wine_prefix "$CFG_RUNNER" "$CFG_PREFIX"
    elif [ "$CFG_IS_WRAPPER" = 1 ]; then
        say "prefix setup    skipped: $CFG_RUNNER is a Proton wrapper (it owns its prefix; first launch initialises it)"
    else
        setup_proton_prefix "$CFG_RUNNER" "$CFG_COMPAT" "$CFG_COMPAT_CLIENT_RUN"
    fi
    write_wine_env
}

# ── Linux main ───────────────────────────────────────────────────────────────
case "${MABI_PATCHER_RUNNER:-auto}" in
    auto|proton|wine) ;;
    *) die "MABI_PATCHER_RUNNER must be auto, proton or wine (got '${MABI_PATCHER_RUNNER:-}')" ;;
esac
SKIP_WINE_SETUP="${MABI_PATCHER_SKIP_WINE_SETUP:-0}"
WINE_ENV_FILE=$(expand_path "${MABI_WINE_ENV_FILE:-$CONFIG_HOME/mabi-patcher/wine.env}")
if [ "$SKIP_WINE_SETUP" = 1 ]; then
    say 'wine setup      skipped (MABI_PATCHER_SKIP_WINE_SETUP=1)'
else
    echo
    echo 'Setting up Wine/Proton'
    setup_wine_setup
fi

case ":$PATH:" in
    *":$BIN:"*) ;;
    *) echo
       say "note: $BIN is not on PATH; add this to your shell profile:"
       say "  export PATH=\"$BIN:\$PATH\"" ;;
esac

echo
echo 'Installed mabi-patcher'
echo "  $DEST/mabi-patcher ($NATIVE_NAME)"
echo "  $DEST/mabi-patcher.exe ($HELPER_NAME, Wine helper)"
if [ "$SKIP_WINE_SETUP" = 1 ]; then
    echo '  Wine setup skipped (MABI_PATCHER_SKIP_WINE_SETUP=1)'
else
    echo
    say "runner          $CFG_RUNNER"
    say "runner kind     $CFG_KIND"
    say "prefix          $CFG_PREFIX"
    if [ "$CFG_KIND" = proton ]; then
        if [ -n "$CFG_COMPAT" ]; then say "compat dir      $CFG_COMPAT"; fi
        if [ "$CFG_IS_WRAPPER" = 1 ]; then say "wrapper         yes (prefix setup left to the wrapper)"; fi
        if [ -n "$CFG_COMPAT_CLIENT_ENV" ]; then say "Steam root      $CFG_COMPAT_CLIENT_ENV"; fi
    fi
    say "game folder     $CFG_GAME_PATH"
    say "env file        $WINE_ENV_FILE"
    say "config source   $CFG_SOURCE"
fi
echo
echo 'Uninstall:'
echo "  rm -rf '$DEST'"
echo "  rm -f '$BIN/mabi-patcher' '$BIN/mabi-patcher.exe'"
if [ -n "$desktop_file" ] && [ -e "$desktop_file" ]; then
    echo "  rm -f '$desktop_file'"
fi
if [ "$SKIP_WINE_SETUP" != 1 ]; then
    echo "  rm -f '$WINE_ENV_FILE' '$WINE_ENV_FILE'.bak-*"
    case "$CFG_PREFIX" in
        "$DEST"/*) echo "  # Dedicated prefix/compat is inside the install folder (removed with $DEST): $CFG_PREFIX" ;;
        *) echo "  # Existing prefix is kept (not deleted): $CFG_PREFIX" ;;
    esac
fi
echo
echo 'CLI examples:'
echo '  mabi-patcher list -i <archive.it>'
if [ "$SKIP_WINE_SETUP" != 1 ]; then
    echo "  mabi-patcher launch -c '$CFG_GAME_PATH'"
fi

if [ "$LAUNCH" = '1' ]; then
    ( "$DEST/mabi-patcher" >/dev/null 2>&1 & ) || say 'could not start the app'
fi

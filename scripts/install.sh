#!/usr/bin/env bash
# Installs mabi-patcher for the current user - and Auryn.exe beside it when the site
# provides it - straight from https://shaggyze.website/mabipatcher. No admin prompt.
#
# Paste into a terminal (bash), or run the one-liner below. The whole file can also be
# copied and pasted into a shell; it needs nothing but curl or wget.
#
#   curl -fsSL https://shaggyze.website/mabipatcher/install.sh | bash
#
# Options (environment variables, so they survive the one-liner):
#   MABI_PATCHER_BASE_URL=<url>   mirror of the site folder (default https://shaggyze.website/mabipatcher)
#   MABI_PATCHER_DIR=<folder>     install folder (default: %LOCALAPPDATA%\Programs\mabi-patcher on
#                                 Windows, ~/.local/share/mabi-patcher on Linux/macOS)
#   MABI_PATCHER_BIN=<folder>     where the launcher symlink goes (Linux/macOS, default ~/.local/bin)
#   MABI_PATCHER_NO_DESKTOP=1     skip the desktop entry (Linux) / shortcuts (Windows)
#   MABI_PATCHER_LAUNCH=1         start the app after installing
#   MABI_AURYN_PATH=<file>        install this Auryn.exe (e.g. the file from your Patreon package)
#   MABI_AURYN_URL=<url>          download Auryn.exe from here instead of the site folder
#
# Auryn Client Patches is a community mod on shaggyze.website behind a Patreon role: the
# site only serves Auryn.exe to people allowed to have it. This script installs it when it is
# available (site folder, MABI_AURYN_PATH or MABI_AURYN_URL) and otherwise points you at
# mabi-patcher > Mods > Community Mods.
set -u

BASE="${MABI_PATCHER_BASE_URL:-https://shaggyze.website/mabipatcher}"
BASE="${BASE%/}"
NO_DESKTOP="${MABI_PATCHER_NO_DESKTOP:-0}"
LAUNCH="${MABI_PATCHER_LAUNCH:-0}"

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
    url=$1; out=$2; min=$3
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

if have curl || have wget; then :; else die 'needs curl or wget'; fi

# Auryn.exe ships as a Patreon-gated community mod; install it when we have it.
install_auryn() {  # install_auryn <dest_dir> <filename>
    dest_dir=$1; target="$1/$2"
    if [ -s "$target" ]; then
        say "Auryn.exe       already installed ($target)"
        return 0
    fi
    tmp="$target.part"
    if [ -n "${MABI_AURYN_PATH:-}" ] && [ -f "$MABI_AURYN_PATH" ]; then
        cp -f "$MABI_AURYN_PATH" "$tmp" || { say 'could not copy Auryn.exe'; return 0; }
    elif [ -f "./Auryn.exe" ]; then
        cp -f "./Auryn.exe" "$tmp" || { say 'could not copy ./Auryn.exe'; return 0; }
    elif [ -n "${MABI_AURYN_URL:-}" ]; then
        fetch_file "$MABI_AURYN_URL" "$tmp" 500000 || { say "could not download $MABI_AURYN_URL"; return 0; }
    elif fetch_file "$BASE/Auryn.exe" "$tmp" 500000; then
        :
    else
        cat <<EOF

Auryn Client Patches is a community mod on shaggyze.website (Patreon role), so there is no
anonymous Auryn.exe to download. Either:
  - install it from the app: mabi-patcher > Mods > Community Mods (sign in, then install
    'Auryn Client Patches'), or
  - give this installer the file or a link you are allowed to use:
        MABI_AURYN_PATH=/path/to/Auryn.exe ./install.sh
        MABI_AURYN_URL=https://... ./install.sh
EOF
        return 0
    fi
    size=$(wc -c < "$tmp" | tr -d ' ')
    if [ "$size" -lt 500000 ]; then
        rm -f "$tmp"
        say 'Auryn.exe looks too small; not installing it'
        return 0
    fi
    mv -f "$tmp" "$target"
    chmod +x "$target" 2>/dev/null || true
    say "Auryn.exe       $target"
}

print_missing_auryn() { install_auryn "$1" "$2" >/dev/null 2>&1 || true; }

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
    DEST="${MABI_PATCHER_DIR:-}"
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
    fetch_file "$BASE/mabi-patcher.exe" "$tmp" 5000000 || { rm -f "$tmp"; die "could not download $BASE/mabi-patcher.exe"; }
    # Windows locks a running exe: close it before replacing the file.
    if have powershell; then
        powershell -NoProfile -Command "Get-Process mabi-patcher -ErrorAction SilentlyContinue | Stop-Process -Force" >/dev/null 2>&1 || true
    fi
    mv -f "$tmp" "$DEST/mabi-patcher.exe"
    win_exe=$(printf '%s' "$DEST/mabi-patcher.exe" | sed -e 's|^/c/|C:/|')
    if have cygpath; then win_exe=$(cygpath -w "$DEST/mabi-patcher.exe"); fi
    say "mabi-patcher.exe $win_exe"
    install_auryn "$DEST" 'Auryn.exe'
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
DEST="${MABI_PATCHER_DIR:-$HOME/.local/share/mabi-patcher}"
BIN="${MABI_PATCHER_BIN:-$HOME/.local/bin}"
echo
echo 'mabi-patcher installer'
say "source:         $BASE"
say "install folder: $DEST"
mkdir -p "$DEST" "$BIN"

# The site publishes whichever Linux builds exist; try the known names in order.
got=""
for name in mabi-patcher-gui-linux-x86_64 mabi-patcher-linux-x86_64 mabi-patcher-linux; do
    if fetch_file "$BASE/$name" "$DEST/mabi-patcher.part" 1000000; then
        mv -f "$DEST/mabi-patcher.part" "$DEST/mabi-patcher"
        chmod +x "$DEST/mabi-patcher"
        got=$name
        say "mabi-patcher    $DEST/mabi-patcher ($name)"
        break
    fi
done
rm -f "$DEST/mabi-patcher.part"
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

install_auryn "$DEST" 'Auryn.exe'
ln -sf "$DEST/mabi-patcher" "$BIN/mabi-patcher"
say "launcher        $BIN/mabi-patcher"

if [ "$NO_DESKTOP" != '1' ] && [ -d "$HOME/.local/share" ]; then
    mkdir -p "$HOME/.local/share/applications"
    icon='applications-games'
    if fetch_file "$BASE/favicon.png" "$DEST/icon.png" 1000; then icon="$DEST/icon.png"; fi
    cat > "$HOME/.local/share/applications/mabi-patcher.desktop" <<EOF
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
    say 'desktop entry   ~/.local/share/applications/mabi-patcher.desktop'
fi

case ":$PATH:" in
    *":$BIN:"*) ;;
    *) echo
       say "note: $BIN is not on PATH; add this to your shell profile:"
       say "  export PATH=\"$BIN:\$PATH\"" ;;
esac

echo
echo 'Installed mabi-patcher'
echo "  $DEST/mabi-patcher"
if [ -s "$DEST/Auryn.exe" ]; then
    echo "  $DEST/Auryn.exe (run it through Wine; copy it into the game's appdata folder,"
    echo '   or install "Auryn Client Patches" from Community Mods so the app places it)'
fi
echo
echo 'CLI examples:'
echo '  mabi-patcher list -i <archive.it>'
echo '  mabi-patcher update -g <game folder>'
echo
echo "Uninstall: rm -rf '$DEST' '$BIN/mabi-patcher' ~/.local/share/applications/mabi-patcher.desktop"

if [ "$LAUNCH" = '1' ]; then
    ( "$DEST/mabi-patcher" >/dev/null 2>&1 & ) || say 'could not start the app'
fi

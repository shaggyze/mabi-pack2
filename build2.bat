@echo off
rem ============================================================
rem  mabi-patcher: UNATTENDED build (no prompts, no pauses on success)
rem
rem  Usage:
rem    build2.bat                     full build (npm install + tauri build + installers)
rem    build2.bat skip-install        reuse gui\node_modules
rem    build2.bat nobundle            skip the NSIS/MSI installers (much faster, exe only)
rem    build2.bat skip-install nobundle nopause
rem
rem  Any flag can be combined. "nopause" also suppresses the pause on failure
rem  (useful for CI/agents). Exit code 0 = success, 1 = failure.
rem ============================================================
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "SKIP_INSTALL=0"
set "NOBUNDLE=0"
set "NO_PAUSE=0"
for %%a in (%*) do (
    if /i "%%~a"=="skip-install" set "SKIP_INSTALL=1"
    if /i "%%~a"=="nobundle"     set "NOBUNDLE=1"
    if /i "%%~a"=="nopause"      set "NO_PAUSE=1"
)

set "VERSION=unknown"
for /f "usebackq tokens=*" %%v in (`powershell -NoProfile -Command "(Get-Content gui/src-tauri/tauri.conf.json -Raw | ConvertFrom-Json).version"`) do set "VERSION=%%v"

echo ========================================
echo mabi-patcher: UNATTENDED BUILD v!VERSION!
echo   skip-install=!SKIP_INSTALL!  nobundle=!NOBUNDLE!
echo ========================================

echo [1/6] Stopping a running mabi-patcher.exe (if any)...
taskkill /F /IM mabi-patcher.exe /T >nul 2>&1
ping -n 3 127.0.0.1 >nul 2>&1
if exist "mabi-patcher.exe" del /f /q "mabi-patcher.exe" >nul 2>&1
if exist "release\mabi-patcher-setup.exe" del /f /q "release\mabi-patcher-setup.exe" >nul 2>&1
if exist "release\mabi-patcher-setup.msi" del /f /q "release\mabi-patcher-setup.msi" >nul 2>&1

echo [2/6] Frontend dependencies...
if "!SKIP_INSTALL!"=="1" if not exist "gui\node_modules" set "SKIP_INSTALL=0"
if "!SKIP_INSTALL!"=="1" (
    echo   - reusing gui\node_modules
) else (
    pushd gui
    call npm install --no-audit --no-fund
    if errorlevel 1 (
        popd
        echo ERROR: npm install failed.
        goto :fail
    )
    popd
)

echo [3/6] Building mabi-patcher (release)...
pushd gui
if "!NOBUNDLE!"=="1" (
    call npm run tauri build -- --no-bundle
) else (
    call npm run tauri build
)
if errorlevel 1 (
    popd
    echo ERROR: Tauri build failed.
    goto :fail
)
popd

echo [4/6] Copying artifacts to the repo root...
xcopy /Y /S "gui\src-tauri\target\release\mabi-patcher*" "." >nul
if exist "mabi-patcher.d" del /f /q "mabi-patcher.d" >nul 2>&1

echo [5/6] Verifying the binary...
if not exist "mabi-patcher.exe" (
    echo ERROR: mabi-patcher.exe is missing after the build.
    goto :fail
)

echo [6/6] Finalizing...
echo.
echo ========================================
echo BUILD SUCCESSFUL - mabi-patcher v!VERSION!
echo Binary:   mabi-patcher.exe
if "!NOBUNDLE!"=="0" (
    echo NSIS:     release\mabi-patcher-setup.exe
    echo MSI:      release\mabi-patcher-setup.msi
)
echo ========================================
exit /b 0

:fail
echo.
echo ========================================
echo BUILD FAILED
echo ========================================
if "!NO_PAUSE!"=="0" pause
exit /b 1

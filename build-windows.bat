@echo off
rem Windows target: the Tauri GUI + installers, via the unattended script.
rem Flags are passed straight through: build-windows.bat skip-install nobundle nopause
call "%~dp0build2.bat" %*
exit /b %errorlevel%

@echo off
setlocal EnableExtensions
title Reset WARDEN Administrator Password

set "WARDEN_BIN=%~dp0dist\warden.exe"
if not exist "%WARDEN_BIN%" (
    echo WARDEN is not built yet. Run install.bat first.
    pause
    exit /b 1
)

echo Stopping WARDEN so the dashboard reloads the password hash...
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" stop
if errorlevel 1 (
    echo Could not stop WARDEN. Password was not changed.
    pause
    exit /b 1
)

"%WARDEN_BIN%" password reset
if errorlevel 1 (
    echo Password reset failed. The existing password is unchanged.
    pause
    exit /b 1
)

echo.
echo Starting WARDEN with the new password...
call "%~dp0start.bat"
exit /b %ERRORLEVEL%

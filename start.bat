@echo off
setlocal EnableExtensions
title WARDEN

rem Make a per-user Python install visible in this batch's child PowerShell.
if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set "PATH=%LOCALAPPDATA%\Programs\Python\Python313;%PATH%"

if not exist "%~dp0dist\warden.exe" (
    echo WARDEN has not been built yet. Run install.bat first.
    pause
    exit /b 1
)

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" start %*
set "WARDEN_EXIT=%ERRORLEVEL%"
if not "%WARDEN_EXIT%"=="0" (
    echo.
    echo WARDEN exited with an error. Review the messages above and .run\logs.
    pause
)
exit /b %WARDEN_EXIT%

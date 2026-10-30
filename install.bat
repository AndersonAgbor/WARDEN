@echo off
setlocal EnableExtensions
title WARDEN Installer

rem WARDEN Windows setup: Python endpoint, Rust agent, and MSVC build tools.
rem Run from the project root. Administrator access may be requested by winget.

where winget >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Windows Package Manager ^(winget^) was not found.
    echo Install or update "App Installer" from the Microsoft Store, then rerun install.bat.
    pause
    exit /b 1
)

echo.
echo Installing Python 3.13...
winget install --id Python.Python.3.13 --exact --accept-package-agreements --accept-source-agreements
if errorlevel 1 (
    echo [ERROR] Python installation failed.
    pause
    exit /b 1
)

echo.
echo Installing Rust stable...
winget install --id Rustlang.Rustup --exact --accept-package-agreements --accept-source-agreements
if errorlevel 1 (
    echo [ERROR] Rust installation failed.
    pause
    exit /b 1
)

echo.
echo Installing Microsoft C++ Build Tools ^(required by bundled SQLite^) ...
winget install --id Microsoft.VisualStudio.2022.BuildTools --exact --silent --accept-package-agreements --accept-source-agreements --override "--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
if errorlevel 1 (
    echo [ERROR] Visual Studio C++ Build Tools installation failed.
    echo Rerun install.bat after resolving the Visual Studio Installer error.
    pause
    exit /b 1
)

set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set "PATH=%LOCALAPPDATA%\Programs\Python\Python313;%PATH%"
set "VSDEVCMD=%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat"
if not exist "%VSDEVCMD%" (
    echo [ERROR] Visual Studio developer tools were not found at:
    echo         %VSDEVCMD%
    pause
    exit /b 1
)
if not exist "%USERPROFILE%\.cargo\bin\cargo.exe" (
    echo [ERROR] Cargo was not found. Close this window and rerun install.bat.
    pause
    exit /b 1
)

echo.
echo Building WARDEN for Windows...
call "%VSDEVCMD%" -no_logo
if errorlevel 1 (
    echo [ERROR] Could not initialize the Visual Studio build environment.
    pause
    exit /b 1
)

pushd "%~dp0rust"
cargo build --release --bins --locked
if errorlevel 1 (
    popd
    echo [ERROR] WARDEN build failed. See the Cargo output above.
    pause
    exit /b 1
)
popd

if not exist "%~dp0dist" mkdir "%~dp0dist"
copy /y "%~dp0rust\target\release\warden.exe" "%~dp0dist\warden.exe" >nul
if errorlevel 1 goto :copy_failed
copy /y "%~dp0rust\target\release\warden-nmh.exe" "%~dp0dist\warden-nmh.exe" >nul
if errorlevel 1 goto :copy_failed

echo.
echo WARDEN is installed and built.
echo Run start.bat to launch the analysis endpoint, agent, dashboard, proxy, and DNS resolver.
echo The browser extension can be loaded from the browser-extension folder.
echo.
pause
exit /b 0

:copy_failed
echo [ERROR] Could not copy the built WARDEN programs into dist.
pause
exit /b 1

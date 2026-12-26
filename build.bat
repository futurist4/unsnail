@echo off
setlocal
cd /d "%~dp0"

set "RUSTFLAGS=-C target-feature=+crt-static --remap-path-prefix=%USERPROFILE%=~ --remap-path-prefix=%CD%=."
cargo build --release --bins
if errorlevel 1 (
    echo Build failed.
    exit /b 1
)

copy /Y "target\release\unsnail.exe" "unsnail.exe" >nul
if errorlevel 1 (
    echo Failed to copy unsnail.exe to project root.
    exit /b 1
)

copy /Y "target\release\unsnail-portable.exe" "unsnail-portable.exe" >nul
if errorlevel 1 (
    echo Failed to copy unsnail-portable.exe to project root.
    exit /b 1
)

powershell -NoProfile -Command "$h1 = (Get-FileHash -Algorithm SHA256 'unsnail.exe').Hash.ToLower(); \"$h1  unsnail.exe\" | Set-Content -Encoding ascii 'unsnail.exe.sha256'; $h2 = (Get-FileHash -Algorithm SHA256 'unsnail-portable.exe').Hash.ToLower(); \"$h2  unsnail-portable.exe\" | Set-Content -Encoding ascii 'unsnail-portable.exe.sha256'"
if errorlevel 1 (
    echo Warning: could not generate SHA-256 checksums.
)

echo Build complete: %~dp0unsnail.exe
echo Portable edition: %~dp0unsnail-portable.exe
if exist "unsnail.exe.sha256" type "unsnail.exe.sha256"
if exist "unsnail-portable.exe.sha256" type "unsnail-portable.exe.sha256"
endlocal

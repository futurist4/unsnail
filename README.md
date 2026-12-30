<div align="center">

<img src="src/asset/logo.png" alt="UnSnail" width="96" height="96" />

# UnSnail

**Native Windows uninstaller and deep leftover cleaner built in Rust.**

<p align="center">
  <a href="https://www.rust-lang.org/"><img src="https://skillicons.dev/icons?i=rust&theme=dark" alt="Built with Rust" height="36" /></a>
</p>

[Download](https://github.com/futurist4/unsnail/releases/latest) &middot; [Capabilities](#capabilities) &middot; [Scan Modes](#scan-modes) &middot; [Build from Source](#building-from-source)

</div>

---

## Overview

Standard Windows uninstallers often leave behind orphaned folders, registry keys, shortcuts, scheduled tasks, and background services. **UnSnail** is a single-binary desktop application that runs each program's built-in uninstaller and follows up with a deep system sweep to remove residual data safely.

Built for Windows 10 and Windows 11, UnSnail scales cleanly on 4K HiDPI displays and backs up deleted artifacts so every cleanup stays reversible.

---

## Capabilities

- **Microsoft Store & UWP / MSIX apps** with native removal and package-data cleanup.
- **Deep leftover engine** combining direct NTFS MFT scanning, full 64-bit / 32-bit registry sweeps, MSI & Inno Setup resolution, shortcuts, and scheduled tasks.
- **Forced Uninstall** by program name or directory for broken, portable, or previously removed software.
- **Quarantine & Recovery** with automatic `.reg` registry exports, file quarantine in `%LOCALAPPDATA%\unsnail\backups`, optional System Restore Points, and process/service cleanup.
- **Built-in Updater** that checks GitHub Releases on startup with one-click download and installation.

---

## Scan Modes

| Mode | Scope | Best For |
| :--- | :--- | :--- |
| **Safe** | Primary install directory, direct uninstall registry keys, and high-confidence vendor paths | Routine removals with minimal review |
| **Moderate** | Safe scope plus extended registry classes, MSI components, shortcuts, scheduled tasks, and AppData | Everyday full cleanup (default) |
| **Advanced** | Moderate scope plus full NTFS MFT sweep, broad heuristic matching, and deep cross-hive registry inspection | Stubborn apps and complete resets |

---

## Download & Verification

Download the latest release from [**GitHub Releases**](https://github.com/futurist4/unsnail/releases/latest):

- **`unsnail.exe`** — full edition (Details & Icons views, Forced Uninstall, Backup Manager, Properties inspector, Options, System Tray).
- **`unsnail-portable.exe`** — compact, single-window portable edition with instant search, 3-column list, right-click cleanup, and zero-trace local backups in `unsnail_data\backups`.

Verify your download against `unsnail.exe.sha256` or `unsnail-portable.exe.sha256`:

```powershell
Get-FileHash -Algorithm SHA256 .\unsnail-portable.exe
```

---

## Building from Source

Requires Windows 10/11 (x64) and the [Rust toolchain](https://rustup.rs/) (`x86_64-pc-windows-msvc`).

```bat
git clone https://github.com/futurist4/unsnail.git
cd unsnail
build.bat
```

`build.bat` compiles `unsnail.exe` in release mode with embedded icon, manifest, and version metadata, and generates `unsnail.exe.sha256` in the project root.

---

## Credits

Created and maintained by **[futurista](https://github.com/futurist4)**.

## License

Licensed under the [MIT License](LICENSE).

![UnSnail](src/asset/banner.png)

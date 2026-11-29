# Packaging

The packaging scripts produce unsigned artifacts on the target operating
system. Signing, notarization, installation, and publication are manual steps.

## Prerequisites

Use Rust 1.95.0 and cargo-guic 0.2.0:

```sh
cargo install cargo-guic --version 0.2.0 --locked
```

Install the [platform build dependencies](setup.md) and the packaging tools
reported by `--check` (`-Check` on Windows). macOS DMG packaging needs `hdiutil`;
Windows needs an MSVC developer environment and Windows SDK. Linux AppImage
packaging needs the host's AppImage tools and FUSE support. The packaging
backend may download tools to its cache.

## Native packages

Configuration is in `crates/nexray-app/Guic.toml`. Run the matching script on
each target OS:

| Host | Command | Default formats |
| --- | --- | --- |
| macOS | `./scripts/package-macos.sh` | `.app`, `.dmg` |
| Linux | `./scripts/package-linux.sh` | `.deb`, `.AppImage` |
| Windows | `./scripts/package-windows.ps1` | NSIS installer |

On macOS and Linux, `--inspect` resolves configuration, `--check` diagnoses
prerequisites, and `--dry-run` prints commands. Windows uses `-Inspect`, `-Check`,
and `-DryRun`. Without these flags, the scripts check prerequisites and build.

Examples:

```sh
./scripts/package-macos.sh --formats app
./scripts/package-macos.sh --target universal-apple-darwin
./scripts/package-linux.sh --formats deb
```

```powershell
./scripts/package-windows.ps1 -Formats nsis,msi,msix
```

Universal macOS builds require both Apple Rust targets and native dependencies
for both architectures. Windows targets are `x86_64-pc-windows-msvc` and
`aarch64-pc-windows-msvc`, on matching native hosts. MSI uses the x86/x64 WiX
backend; MSIX needs `makeappx.exe` from the Windows SDK. `-Formats` accepts
PowerShell arrays or comma-separated strings.

Read the command's JSON report for artifact paths and completion status. A
failed multi-format run can leave partial outputs. Outputs are under Cargo's
target directory in `guic/<package-id-hash>/artifacts/attempt-*/`.

## Portable staging

To stage a release binary and platform integration files:

```sh
cargo run --locked -p xtask -- package
```

Use `--target <target-triple>` for a cross-compiled target and `--output <path>`
to change the default `dist/` directory. Files are staged under
`dist/<target-triple>/`, including the executable, README, project license, and
platform-specific file-association files. On macOS this also creates a minimal
`Nexray.app` bundle. Cargo's configured target directory is respected.

## Platform integration

The application identifier is `dev.shellrow.nexray`. Native packages declare
`.pcap`, `.cap`, and `.pcapng` associations. Icons are in `packaging/icons/`;
`python3 packaging/icons/generate.py` regenerates the PNG and ICO without
changing the packaging configuration. Packaging does not embed an icon in the
Windows executable.

- macOS: verify Finder file opening, including when Nexray is already running.
  Sign with Developer ID, notarize, and staple before distribution.
- Windows: inspect runtime imports and provide the matching Visual C++ runtime.
  Npcap is a separate dependency for live capture. For MSIX signing, set
  `platform.windows.backend.cargo-packager.msix-publisher` to the certificate's
  subject; the default is `CN=shellrow`. Prerelease versions require an explicit
  `msix-version`. Sign and verify the executable and installer separately.
- Linux: build on the oldest supported distribution and verify the configured
  Debian dependencies against the executable's imports. Install
  `packaging/linux/nexray-mime.xml` if its MIME definitions are unavailable,
  then refresh the desktop and MIME databases. Packages do not grant capture
  privileges.

Portable staging supplies `register-file-types.ps1` on Windows for per-user
Open With registration. Run it with `-Executable <absolute-path>`; add `-Remove`
to unregister. It does not change the default app. On Linux, install the staged
`.desktop` and MIME files and ensure `nexray` is on PATH. Native packaging uses
its own association configuration instead of these portable staging files.

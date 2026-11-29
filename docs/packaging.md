# Packaging Nexray

Run these commands manually in a checkout of the same revision on each build
host. The application identifier is `com.foctal.nexray`. Each script builds
locally. Submit the Windows package in Partner Center
and attach the macOS and Linux downloads to the GitHub Release manually.

| Build host | Manual build command | Distribution artifact |
| --- | --- | --- |
| Apple Silicon Mac | `./scripts/package-macos.sh --release` | Developer ID signed, notarized and stapled arm64 DMG |
| Ubuntu 24.04 x86_64 | `./scripts/package-linux.sh --release` | x86_64 AppImage, amd64 deb and x86_64 RPM |
| Windows 11 x64 | `.\scripts\package-windows.ps1 -Store` | x64 MSIX for Microsoft Store submission |

Install the [platform build dependencies](setup.md). From the repository root,
install the packaging CLI on each host. Rust 1.95.0 is selected by
`rust-toolchain.toml`. The CLI may download native packaging tools on first use.

```sh
cargo +1.95.0 install cargo-guic --version 0.2.1 --locked
cargo guic --version
```

## Apple Silicon macOS

Install Xcode and its build tools, including the Metal toolchain required by the
renderer. Run from an account whose Keychain contains a Developer ID Application
certificate and its private key. List the identities and, once per account,
store notarization credentials interactively under a profile of your choice.

```sh
security find-identity -v -p codesigning
xcrun notarytool store-credentials "nexray-notary"
```

Copy the full certificate name from the first command. The two environment
variables identify Keychain entries. Enter the account credentials only at the
`notarytool` prompt.

```sh
export NEXRAY_SIGNING_IDENTITY='Developer ID Application: YOUR NAME (TEAMID)'
export NEXRAY_NOTARY_PROFILE='nexray-notary'
./scripts/package-macos.sh --release --check
./scripts/package-macos.sh --release
```

The build uses a temporary GUIC configuration. The packager signs the app with
the hardened runtime, builds and signs the DMG, submits the DMG to Apple and
waits for acceptance. It staples and validates the ticket before reporting
success. The check verifies tools and the local signing identity. Apple
authenticates the notarization profile during submission.

Use the `.dmg` at `outputs[].path` in the successful build report. Check that
`complete` is true and `code_signing`, `notarization` and `stapling` are all
`verified`. To check the final download independently, set `DMG` to that path.

```sh
xcrun stapler validate "$DMG"
hdiutil verify "$DMG"
spctl --assess --type open --context context:primary-signature --verbose=2 "$DMG"
```

Mount the image, copy Nexray to Applications, and test Finder file opening both
at launch and with Nexray already running. Apple documents how to inspect a
rejected submission using its submission ID. [Apple notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)

## Ubuntu x86_64

In addition to the GUI dependencies, install RPM tools and FUSE 2 support.
Build as your normal user in an x86_64 GNU/Linux environment.

```sh
sudo apt update
sudo apt install build-essential pkg-config libfontconfig-dev libwayland-dev libxkbcommon-x11-dev libfuse2t64 rpm file
./scripts/package-linux.sh --release --check
./scripts/package-linux.sh --release
```

Use the current GUIC build report for the `.deb` and `.AppImage` paths. The
script also stages the release executable through `xtask` and builds an RPM
using `packaging/linux/nexray.spec` and the Cargo package version. It prints
the RPM path under `dist/rpm-<attempt>/x86_64/`. To rebuild a subset, use
`--formats rpm`, `--formats deb,appimage`, or another comma-separated selection.

Set `DEB`, `APPIMAGE` and `RPM` to the resulting paths. Inspect the packages
and run the AppImage from a graphical session.

```sh
dpkg-deb --info "$DEB"
rpm -qpl "$RPM"
rpm -qpR "$RPM"
chmod +x "$APPIMAGE"
"$APPIMAGE"
```

Test the deb on a clean Ubuntu system and the RPM on the intended RPM-based
distribution. The Ubuntu build host determines the executable's minimum
library versions. Open `assets/samples/example.pcap` as a regular user and
verify file associations. Live capture requires separately configured capture
permissions. See [platform setup](setup.md).

## Windows x64 Microsoft Store

Use an x64 Visual Studio Developer PowerShell with the MSVC C++ tools and
Windows SDK. Copy Nexray's registered **Package/Identity/Name** from Partner
Center under **Product management → Product identity**. The Windows settings
in `Guic.toml` use the shared publisher display name (`Foctal`) and certificate
subject (`CN=9AFE89F1-7584-4DF8-95AD-66CFCE94E1C0`).

```powershell
$env:NEXRAY_STORE_IDENTITY_NAME = '<Package/Identity/Name>'

.\scripts\package-windows.ps1 -Store -Check
.\scripts\package-windows.ps1 -Store
```

You can also pass the registered name with `-IdentityName`. To override the
configured publisher or display name, pass `-Publisher` or `-PublisherDisplayName`,
or set `NEXRAY_STORE_PUBLISHER` or `NEXRAY_STORE_PUBLISHER_DISPLAY_NAME`. If local script execution is disabled on the build VM, start a
child shell with `powershell.exe -ExecutionPolicy RemoteSigned` from Developer
PowerShell and run the commands there.

GUIC derives the MSIX version from the Cargo version. Nexray **0.1.0** produces
**0.1.0.0**. Microsoft documents a positive major component for Windows 10/11
UWP Store packages. If Partner Center requires a positive major for this
desktop submission, use `-StoreVersion 1.0.0.0`. Subsequent submissions must
advance the accepted package version and keep the fourth component zero.
[Microsoft Store package requirements](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/app-package-requirements)

The script uses the MSIX from the current GUIC build, applies the Store identity
to its manifest, and runs Windows SDK MakeAppx with validation enabled. Submit
the file printed after **Store submission package**, named
`Nexray-<store-version>-x64-store.msix`. The intermediate package uses the
project's local identity. Microsoft signs the submitted package during Store
publication. Link to the Store product page from the GitHub Release.

Before submission, set `$StoreMsix` to the final path, unpack it into a new
directory and compare the manifest with Partner Center. Run the Windows App Certification Kit and
verify the matching Visual C++ runtime on a clean install. For the reviewer,
describe the `runFullTrust` capability used by the native desktop app, how to
open a sample capture offline, and the separate Npcap requirement for live capture.

```powershell
MakeAppx.exe unpack /p $StoreMsix /d .\store-inspection /no
Get-Content .\store-inspection\AppxManifest.xml
```

## Other packaging commands

`--dry-run` previews the selected steps and `--inspect` resolves GUIC settings
(Windows uses `-DryRun` and `-Inspect`). The plain scripts retain their custom
packaging defaults from `crates/nexray-app/Guic.toml`. Examples include an
unsigned macOS app, a universal macOS build, and local Windows installers.

```sh
./scripts/package-macos.sh --formats app
./scripts/package-macos.sh --target universal-apple-darwin
./scripts/package-linux.sh --formats deb
```

```powershell
.\scripts\package-windows.ps1 -Formats nsis,msi,msix
```

Universal builds need both Apple Rust targets and native dependencies.
Windows custom builds also support native ARM64. MSI requires the x86/x64 WiX
backend. For direct MSIX distribution, match the package publisher to your
certificate, sign the package and verify the signature.

GUIC records each attempt under Cargo's target directory in
`guic/<package-id-hash>/artifacts/attempt-*/`. Use the paths from the current
successful invocation. A failed run can leave partial outputs. Compute
distribution checksums after all signing and stapling steps.

## Portable staging and file associations

`cargo run --locked -p xtask -- package` stages the unsigned executable,
README, license and platform integration files under `dist/<target-triple>/`.
Use `--output <path>` or `--target <triple>` after `package` to change the
destination or target. On macOS this also stages a minimal app bundle.

Native packages declare associations for `.pcap`, `.cap` and `.pcapng`.
On Windows, portable staging includes `register-file-types.ps1` for per-user
Open With registration. Pass `-Executable <absolute-path>`, or add `-Remove`
to unregister. On Linux, install the staged desktop and MIME files and the `nexray.png` icon (hicolor,
512x512/apps), refresh
the desktop and MIME databases, and ensure `nexray` is on PATH. Native package
icons come from `packaging/icons/`. Run `python3 packaging/icons/generate.py`
to regenerate the PNG and ICO.

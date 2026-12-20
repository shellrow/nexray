# Platform setup

Offline file analysis does not require packet-capture privileges. Live capture
requires access to the operating system's capture backend. Use an interface on
which you have permission to capture traffic.

## macOS

Install Xcode with the Metal toolchain and the Rust toolchain selected by
`rust-toolchain.toml`. The macOS build compiles GPU shaders. Verify that the
active Xcode installation provides both tools before building.

```sh
xcrun -sdk macosx metal --version
xcrun -sdk macosx --find metallib
```

Live capture requires access to BPF devices. Ask your administrator to
configure that access. Loopback and raw-IP point-to-point interfaces are
unsupported.

## Linux

On Ubuntu 24.04, install the build dependencies:

```sh
sudo apt install build-essential pkg-config libfontconfig-dev libwayland-dev libxkbcommon-x11-dev
```

Run Nexray from an X11 or Wayland desktop session with a working graphics
driver. On a minimal Ubuntu desktop check that `libvulkan1` and an appropriate
Vulkan driver are installed.

Live capture requires raw-packet privileges. An administrator can grant access
to the installed binary through file capabilities. Avoid running the GUI as root.
Replacing or rebuilding the binary can remove those capabilities.

File dialogs use the desktop portal. If file capabilities prevent portal
access, install `zenity` (`sudo apt install zenity` on Ubuntu). Nexray uses
it as a fallback for the “Portal operation not allowed” error.

Linux loopback is supported; raw-IP point-to-point interfaces are not.

## Windows

Use an MSVC Rust toolchain, Visual Studio C++ build tools, and a Windows SDK.
Build from a Visual Studio developer shell if the tools are not on PATH.

Live capture requires a separately installed Npcap-compatible runtime. The
backend looks for Packet.dll in system directories. Do not copy DLLs next
to a capture file or the executable. Building Nexray requires neither the
Npcap SDK nor its import library. If Npcap is configured for administrator-only
access, ask your administrator about capture permissions. Loopback and raw-IP
tunnel capture are not supported.

The Store package declares the Visual C++ desktop runtime as a dependency.
Standalone builds may require the Microsoft Visual C++ Redistributable
matching their architecture.

See the [README](../README.md#build-and-launch) for build commands, filters,
capture options, and saving sessions.

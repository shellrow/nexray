Name:           nexray
Version:        %{nexray_version}
Release:        1%{?dist}
Summary:        A native network packet analyzer
License:        Apache-2.0
URL:            https://github.com/shellrow/nexray
ExclusiveArch:  x86_64

# Use the release executable and integration files produced by xtask.
Source0:        nexray
Source1:        LICENSE
Source2:        com.foctal.nexray.desktop
Source3:        nexray-mime.xml
Source4:        nexray.png

# The graphics backend loads Vulkan at runtime.
Requires:       libvulkan.so.1()(64bit)
%global debug_package %{nil}

%description
Nexray is a desktop application for live packet capture and offline
analysis of network capture files.

%install
install -Dm0755 "%{SOURCE0}" "%{buildroot}%{_bindir}/nexray"
install -Dm0644 "%{SOURCE1}" "%{buildroot}%{_licensedir}/%{name}/LICENSE"
install -Dm0644 "%{SOURCE2}" "%{buildroot}%{_datadir}/applications/com.foctal.nexray.desktop"
install -Dm0644 "%{SOURCE3}" "%{buildroot}%{_datadir}/mime/packages/com.foctal.nexray.xml"
install -Dm0644 "%{SOURCE4}" "%{buildroot}%{_datadir}/icons/hicolor/512x512/apps/nexray.png"

%files
%{_bindir}/nexray
%license %{_licensedir}/%{name}/LICENSE
%{_datadir}/applications/com.foctal.nexray.desktop
%{_datadir}/mime/packages/com.foctal.nexray.xml
%{_datadir}/icons/hicolor/512x512/apps/nexray.png

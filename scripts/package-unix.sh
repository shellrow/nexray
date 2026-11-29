#!/usr/bin/env bash
# Shared implementation for the native macOS and Linux entry points.
set -euo pipefail

platform=${1:?Use package-macos.sh or package-linux.sh}
shift
action=build
release=false
target=
formats=
dry_run=false

usage() {
    cat <<HELP
Usage: package-$platform.sh [--release] [--inspect | --check] [--dry-run]
       package-$platform.sh [--target TARGET] [--formats LIST] [--inspect | --check] [--dry-run]

  --release       macOS: sign and notarize an arm64 DMG with Developer ID.
                  Linux: build x86_64 deb, AppImage and RPM packages.
  --inspect       Resolve configuration without building.
  --check         Diagnose prerequisites without building.
  --target TARGET Select a Rust target for a custom build.
  --formats LIST  macOS: app,dmg; Linux: deb,appimage,rpm (RPM requires x86_64).
  --dry-run       Show the selected steps without executing them.
  -h, --help      Show this help.

macOS release builds read NEXRAY_SIGNING_IDENTITY and NEXRAY_NOTARY_PROFILE.
Custom macOS builds use the signing settings in Guic.toml. See docs/packaging.md.
HELP
}
fail() { echo "Error: $*" >&2; exit 2; }
while (($#)); do
    case "$1" in
        --inspect|--check)
            [[ "$action" == build ]] || fail 'Choose only one mode.'
            if [[ "$1" == --inspect ]]; then action=inspect; else action=doctor; fi
            shift ;;
        --target|--formats)
            [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || fail "$1 requires a value."
            if [[ "$1" == --target ]]; then target=$2; else formats=$2; fi
            shift 2 ;;
        --release) release=true; shift ;;
        --dry-run) dry_run=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Unknown option: $1" ;;
    esac
done

if "$release" && [[ -n "$target$formats" ]]; then
    fail '--release selects its own target and formats.'
fi
rpm=false
case "$platform" in
    macos)
        [[ "$(uname -s)" == Darwin ]] || fail 'macOS packaging requires macOS.'
        if "$release"; then
            target=aarch64-apple-darwin
            formats=dmg
        fi
        [[ -z "$target" || "$target" == aarch64-apple-darwin || "$target" == x86_64-apple-darwin || "$target" == universal-apple-darwin ]] || fail 'Unsupported macOS target.'
        [[ -z "$formats" || "$formats" =~ ^(app|dmg)(,(app|dmg))*$ ]] || fail 'Use app and/or dmg formats.' ;;
    linux)
        [[ "$(uname -s)" == Linux ]] || fail 'Linux packaging requires Linux.'
        if "$release"; then
            target=x86_64-unknown-linux-gnu
            formats=deb,appimage,rpm
        fi
        [[ -z "$target" || "$target" == *-unknown-linux-gnu ]] || fail 'Use a native Linux GNU target.'
        [[ -z "$formats" || "$formats" =~ ^(deb|appimage|rpm)(,(deb|appimage|rpm))*$ ]] || fail 'Use deb, appimage and/or rpm formats.'
        if [[ ",$formats," == *,rpm,* ]]; then
            rpm=true
            target=${target:-x86_64-unknown-linux-gnu}
            [[ "$target" == x86_64-unknown-linux-gnu && "$(uname -m)" == x86_64 ]] || fail 'RPM packaging requires native x86_64 Linux.'
            guic_formats=()
            IFS=, read -ra requested <<< "$formats"
            for format in "${requested[@]}"; do
                if [[ "$format" != rpm ]]; then guic_formats+=("$format"); fi
            done
            formats=$(IFS=,; echo "${guic_formats[*]-}")
        fi ;;
    *) fail 'Unsupported platform.' ;;
esac

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
config="$PWD/crates/nexray-app/Guic.toml"
run() {
    if "$dry_run"; then
        printf '%q ' "$@"
        printf '\n'
    else
        "$@"
    fi
}

if "$rpm"; then
    if [[ "$action" == doctor ]]; then run cargo pkgid --locked -p nexray; fi
    if [[ "$action" != inspect ]]; then
        run rpmbuild --version
    fi
    echo 'RPM: packaging/linux/nexray.spec (x86_64); output: dist/rpm-*/x86_64/' >&2
fi

if [[ "$platform" == macos ]] && "$release"; then
    if "$dry_run"; then
        echo 'Use a temporary config requiring Developer ID signing and notarization with the specified Keychain profile.' >&2
        config="$PWD/crates/nexray-app/<temporary-release-config>"
    else
        [[ "${NEXRAY_SIGNING_IDENTITY:-}" == 'Developer ID Application: '* ]] || fail 'Set NEXRAY_SIGNING_IDENTITY to the full Developer ID Application certificate name.'
        [[ -n "${NEXRAY_NOTARY_PROFILE:-}" ]] || fail 'Set NEXRAY_NOTARY_PROFILE to a stored notarytool Keychain profile.'
        if [[ "$action" != inspect ]]; then
            identities=$(security find-identity -v -p codesigning)
            grep -Fq -- "\"$NEXRAY_SIGNING_IDENTITY\"" <<< "$identities" || fail 'The selected Developer ID Application identity is unavailable.'
            xcrun --find notarytool >/dev/null
            xcrun --find stapler >/dev/null
        fi
        # Keep relative icon and resource paths anchored beside Guic.toml.
        release_config=$(mktemp "$PWD/crates/nexray-app/.Guic-release.XXXXXX")
        trap 'rm -f -- "$release_config"' EXIT
        cp "$config" "$release_config"
        python3 - >> "$release_config" <<'PY'
import json
import os

print('\n[platform.macos.signing]')
print('code-signing = "required"')
print('notarization = "required"')
for key, env in [('macos-identity', 'NEXRAY_SIGNING_IDENTITY'),
                 ('macos-keychain-profile', 'NEXRAY_NOTARY_PROFILE')]:
    print(f'{key} = {json.dumps(os.environ[env], ensure_ascii=False)}')
PY
        config=$release_config
    fi
fi

if ! "$rpm" || [[ -n "$formats" ]]; then
    selectors=(--config "$config")
    if [[ -n "$target" ]]; then selectors+=(--target "$target"); fi
    if [[ -n "$formats" ]]; then selectors+=(--formats "$formats"); fi
    if [[ "$action" == build ]]; then
        run cargo guic doctor "${selectors[@]}"
        if [[ "$platform" == macos ]] && "$release"; then selectors+=(--execute-signing); fi
    fi
    run cargo guic "$action" "${selectors[@]}"
fi

if "$rpm" && [[ "$action" == build ]]; then
    if "$dry_run"; then
        work='<temporary-rpm-workdir>'
        output="$PWD/dist/rpm-<attempt>"
        version='<Cargo version>'
    else
        package_id=$(cargo pkgid --locked -p nexray)
        version=${package_id##*#}
        version=${version##*@}
        work=$(mktemp -d)
        trap 'rm -rf -- "$work"' EXIT
        mkdir -p dist
        output=$(mktemp -d "$PWD/dist/rpm-XXXXXX")
    fi
    run cargo run --locked -p xtask -- package --target "$target" --output "$work/stage"
    sources="$work/stage/$target"
    run rpmbuild -bb --define "_topdir $work/build" --define "_sourcedir $sources" \
        --define "_rpmdir $output" --define "nexray_version $version" packaging/linux/nexray.spec
    if ! "$dry_run"; then
        packages=("$output"/x86_64/*.rpm)
        [[ -f "${packages[0]}" ]] || fail "rpmbuild produced no x86_64 RPM under $output."
        printf 'RPM: %s\n' "${packages[@]}"
    fi
fi

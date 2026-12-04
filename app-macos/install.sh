#!/usr/bin/env bash
# Builds, tests, and installs OwO Control.app for Apple Silicon Macs (arm64-apple-macos15.0).
#
#   ./app-macos/install.sh test       run pure-Swift unit tests
#   ./app-macos/install.sh build      build OwO Control.app only, install nothing
#   ./app-macos/install.sh install    build and install into ~/Applications/OwO Control.app
#   ./app-macos/install.sh uninstall  remove OwO Control.app from ~/Applications
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd -P)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
cd -- "$SCRIPT_DIR"

NAME="OwO Control"
EXE="OwOControl"
ENTITLEMENTS="$REPO_ROOT/entitlements/owo-control.plist"

# Keep build artifacts outside the git checkout and honor TMPDIR / RUNNER_TEMP.
TMP_ROOT="${TMPDIR:-${RUNNER_TEMP:-$HOME/Library/Caches}}"
TMP_ROOT="${TMP_ROOT%/}"
BUILD="$TMP_ROOT/owo-control-app-build"
BUILT="$BUILD/$NAME.app"
APP="$HOME/Applications/$NAME.app"

CLEANUP_TEST_DIR=""

say() { printf 'owo-control-app: %s\n' "$*"; }

require_apple_silicon() {
    local arch
    arch="$(uname -m)"
    if [ "$arch" != "arm64" ]; then
        say "OwO Control.app targets Apple Silicon (arm64) Macs only; found $arch"
        exit 1
    fi
}

need_tools() {
    if ! command -v swiftc >/dev/null 2>&1 || ! command -v iconutil >/dev/null 2>&1; then
        say "Apple Command Line Tools (swiftc, iconutil) are required"
        exit 1
    fi
}

ensure_build_dir() {
    if [ -L "$BUILD" ]; then
        say "refusing symlink build directory: $BUILD"
        exit 1
    fi
    mkdir -p -- "$BUILD"
    chmod -- 700 "$BUILD"
}

cleanup_tests() {
    if [ -n "$CLEANUP_TEST_DIR" ]; then
        rm -rf -- "$CLEANUP_TEST_DIR"
        CLEANUP_TEST_DIR=""
    fi
}

build() {
    require_apple_silicon
    need_tools
    ensure_build_dir
    say "building $NAME.app for Apple Silicon (arm64-apple-macos15.0)"

    rm -rf -- "$BUILT" "$BUILD/AppIcon.iconset"
    mkdir -p -- "$BUILT/Contents/MacOS" "$BUILT/Contents/Resources"
    cp -- Info.plist "$BUILT/Contents/Info.plist"

    swift src/Icon.swift "$BUILD" >/dev/null
    iconutil -c icns "$BUILD/AppIcon.iconset" -o "$BUILT/Contents/Resources/AppIcon.icns"

    swiftc -O -whole-module-optimization -swift-version 5 -target arm64-apple-macos15.0 \
        src/Core.swift src/Views.swift src/AppMain.swift \
        -o "$BUILT/Contents/MacOS/$EXE"

    file "$BUILT/Contents/MacOS/$EXE" | grep -q "arm64"

    xattr -cr -- "$BUILT"
    if [ -f "$ENTITLEMENTS" ]; then
        codesign --force --sign - --entitlements "$ENTITLEMENTS" -- "$BUILT"
    else
        codesign --force --sign - -- "$BUILT"
    fi
    codesign --verify --deep --strict -- "$BUILT"

    # Zero-network entitlements lint on the signed Zone B1 bundle.
    local dumped_entitlements
    dumped_entitlements="$(codesign -d --entitlements - --xml "$BUILT" 2>/dev/null || true)"
    if printf '%s' "$dumped_entitlements" | grep -qE 'com\.apple\.security\.network\.(client|server)'; then
        say "ERROR: Zone B1 OwO Control.app unexpectedly carries a network entitlement!" >&2
        exit 1
    fi
}

run_tests() {
    require_apple_silicon
    need_tools
    ensure_build_dir
    CLEANUP_TEST_DIR="$(mktemp -d "$BUILD/tests.XXXXXX")"
    trap cleanup_tests EXIT INT TERM
    swiftc -swift-version 5 -target arm64-apple-macos15.0 \
        src/Core.swift tests/tests.swift -o "$CLEANUP_TEST_DIR/tests"
    "$CLEANUP_TEST_DIR/tests"
    cleanup_tests
    trap - EXIT INT TERM
}

case "${1:-build}" in
test)
    run_tests
    ;;
build)
    build
    say "built $BUILT (arm64, zero-network verified)"
    ;;
install)
    build
    say "installing to $APP"
    mkdir -p -- "$HOME/Applications"
    rm -rf -- "$APP"
    ditto -- "$BUILT" "$APP"
    say "installed $APP"
    ;;
uninstall)
    rm -rf -- "$APP"
    say "removed $APP (config in ~/.config/owo/ preserved)"
    ;;
*)
    say "usage: ./app-macos/install.sh [test | build | install | uninstall]"
    exit 1
    ;;
esac

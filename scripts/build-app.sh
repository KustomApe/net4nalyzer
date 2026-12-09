#!/bin/bash
# Builds Net4nalyzer.app into ./build (release, ad-hoc signed).
set -euo pipefail
cd "$(dirname "$0")/.."

# Command Line Tools 27.x ships an SDK whose SwiftUI declares @State as a macro,
# but not the SwiftUIMacros plugin that implements it (only Xcode has it).
# Without Xcode, fall back to the newest installed SDK older than 27.
if [ -z "${SDKROOT:-}" ]; then
    DEV_DIR="$(xcode-select -p)"
    if [ ! -e "$DEV_DIR/usr/lib/swift/host/plugins/libSwiftUIMacros.dylib" ] &&
       [ ! -e "$DEV_DIR/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/host/plugins/libSwiftUIMacros.dylib" ]; then
        FALLBACK="$(ls -d "$DEV_DIR"/SDKs/MacOSX2[0-6].*.sdk 2>/dev/null | sort -V | tail -1 || true)"
        if [ -n "$FALLBACK" ]; then
            echo "SwiftUIMacros plugin not found; building with $FALLBACK"
            export SDKROOT="$FALLBACK"
        fi
    fi
fi

swift build -c release
BIN="$(swift build -c release --show-bin-path)/Net4nalyzer"
APP="build/Net4nalyzer.app"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/Net4nalyzer"
cp Resources/Info.plist "$APP/Contents/Info.plist"
[ -f Resources/AppIcon.icns ] && cp Resources/AppIcon.icns "$APP/Contents/Resources/"
codesign --force --sign - "$APP"
echo "Built $APP"

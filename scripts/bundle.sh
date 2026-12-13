#!/usr/bin/env bash
# Builds Net4nalyzer.app (release) into build/, or into the directory given with --out.
#
#   scripts/bundle.sh                     # ad-hoc signed build/Net4nalyzer.app
#   IDENTITY="Developer ID Application: …" scripts/bundle.sh   # signed with hardened runtime
#   scripts/bundle.sh --out "$prefix"     # used by the Homebrew formula
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=build
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

VERSION="${VERSION:-$(tr -d '[:space:]' < VERSION)}"
BUILD="${BUILD:-$(git rev-list --count HEAD 2>/dev/null || echo 1)}"
IDENTITY="${IDENTITY:--}"

cargo build --release --locked -p net4nalyzer ${CARGO_FEATURES:+--features "$CARGO_FEATURES"}

APP="$OUT/Net4nalyzer.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/release/net4nalyzer "$APP/Contents/MacOS/net4nalyzer"
sed -e "s/@version@/$VERSION/g" -e "s/@build@/$BUILD/g" packaging/Info.plist > "$APP/Contents/Info.plist"
cp packaging/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"

if [ "$IDENTITY" = "-" ]; then
    codesign --force --sign - "$APP"
else
    codesign --force --options runtime --timestamp --sign "$IDENTITY" "$APP"
fi
codesign --verify --strict "$APP"
echo "Built $APP ($VERSION, build $BUILD)"

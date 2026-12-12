#!/usr/bin/env bash
# Builds the app and packs it for a GitHub release: dist/Net4nalyzer-macos-arm64.zip and its SHA-256.
set -euo pipefail
cd "$(dirname "$0")/.."

scripts/bundle.sh --out build
rm -rf dist
mkdir -p dist
ZIP=dist/Net4nalyzer-macos-arm64.zip
ditto -c -k --keepParent build/Net4nalyzer.app "$ZIP"
shasum -a 256 "$ZIP" | cut -d' ' -f1 > "$ZIP.sha256"
echo "$ZIP sha256=$(cat "$ZIP.sha256")"

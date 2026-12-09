#!/bin/bash
set -euo pipefail

source_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
root="$(cd -- "$source_dir/../.." && pwd)"
bundle="$root/dist/macos/openPass.app"
mkdir -p "$bundle/Contents/MacOS"
/usr/bin/install -m 0644 "$source_dir/Info.plist" "$bundle/Contents/Info.plist"
/usr/bin/xcrun swiftc -target "$(uname -m)-apple-macos13.0" -O \
  "$source_dir/main.swift" -o "$bundle/Contents/MacOS/openPass"
/usr/bin/plutil -lint "$bundle/Contents/Info.plist"

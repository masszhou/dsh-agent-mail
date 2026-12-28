#!/bin/bash
set -euo pipefail

if [[ $# != 1 || "$1" != *.icns || -d "$1" ]]; then
    echo "Usage: build-icon.sh destination.icns" >&2
    exit 2
fi

source_dir="$(cd "$(dirname "$0")" && pwd)"
output="$1"
[[ "$output" == /* ]] || output="$PWD/$output"
mkdir -p "$(dirname "$output")"
temp="$(mktemp -d "${TMPDIR:-/tmp}/agent-mail-icon.XXXXXXXX")"
trap 'rm -rf "$temp"' EXIT

xcrun swiftc -swift-version 5 -target "$(uname -m)-apple-macosx14.0" \
    -module-cache-path "$temp/Modules" "$source_dir/AppIcon.swift" -o "$temp/render"
"$temp/render" "$temp/Agent.icns"
mv -f "$temp/Agent.icns" "$output"

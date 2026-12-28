#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
dest=${1:-"$PWD/macos/build"}
mkdir -p "$dest"
work="$(mktemp -d "$dest/.build.XXXXXXXX")"
bundle="$work/Agent Mail.app"
args=()
identifier="app.agentmail.mac"
if [[ "${2-}" = "--testing" ]]; then
    identifier="$identifier.testing"
    args=(-DTESTING)
fi
mkdir -p "$bundle/Contents/"{MacOS,Resources/{host,macos}}
version=$(node -p "require('./package.json').version")
cat > "$bundle/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Agent Mail</string>
<key>CFBundleDisplayName</key><string>Agent Mail</string>
<key>CFBundleIdentifier</key><string>$identifier</string>
<key>CFBundleExecutable</key><string>AgentMail</string>
<key>CFBundleIconFile</key><string>AppIcon.icns</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>LSUIElement</key><true/>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleVersion</key><string>$version</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
cp host/*.py "$bundle/Contents/Resources/host/"
cp macos/bridge.py "$bundle/Contents/Resources/macos/"
macos/assets/build-icon.sh "$bundle/Contents/Resources/AppIcon.icns"
xcrun swiftc -swift-version 5 -target "$(uname -m)-apple-macosx14.0" -parse-as-library ${args[@]+"${args[@]}"} macos/*.swift -o "$bundle/Contents/MacOS/AgentMail"
codesign --force --sign - --identifier "$identifier" "$bundle"
codesign --verify --strict "$bundle"
test ! -e "$dest/Agent Mail.app" || mv "$dest/Agent Mail.app" "$work/previous.app"
mv "$bundle" "$dest/"
if [[ ! -e "$work/previous.app" ]]; then rmdir "$work"; fi
printf '%s\n' "$dest/Agent Mail.app"

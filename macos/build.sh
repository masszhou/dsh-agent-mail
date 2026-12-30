#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
dest=${1:-"$PWD/macos/build"}
mkdir -p "$dest"
work="$(mktemp -d "$dest/.build.XXXXXXXX")"
bundle="$work/Agent Mail.app"
args=()
identifier="app.agentmail.mac"
profile=release
if [[ "${2-}" = "--testing" ]]; then
    identifier="$identifier.testing"
    args=(-DTESTING)
    profile=debug
elif [[ -n "${2-}" ]]; then
    echo "Usage: macos/build.sh [DESTINATION] [--testing]" >&2
    exit 2
fi
mkdir -p "$bundle/Contents/"{MacOS,Helpers,Resources}
# Build and embed one Rust executable. The Host and the local App bridge
# run the same signed bytes. No credential lookup occurs during the build.
target="${CARGO_TARGET_DIR:-"$PWD/target"}"
if [[ "$profile" = release ]]; then
    cargo build --locked --release --bin agent-mail
else
    cargo build --locked --bin agent-mail
fi
helper="$bundle/Contents/Helpers/agent-mail"
install -m 700 "$target/$profile/agent-mail" "$helper"
version="$("$helper" --version)"
[[ "$version" =~ ^agent-mail\ ([0-9]+\.[0-9]+\.[0-9]+)$ ]] || { echo "Unexpected Host version" >&2; exit 1; }
version="${BASH_REMATCH[1]}"
commit="${AGENT_MAIL_COMMIT:-local}"
[[ "$commit" = local || "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "Invalid source pin" >&2; exit 1; }
identity="${AGENT_MAIL_SIGN_IDENTITY:--}"
kind="certificate"
[[ "$identity" != "-" ]] || kind="adhoc"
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
<key>AgentMailCommit</key><string>$commit</string>
<key>AgentMailSignature</key><string>$kind</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
macos/assets/build-icon.sh "$bundle/Contents/Resources/AppIcon.icns"
xcrun swiftc -swift-version 5 -target "$(uname -m)-apple-macosx14.0" -parse-as-library \
    -module-cache-path "$work/Modules" ${args[@]+"${args[@]}"} macos/*.swift -o "$bundle/Contents/MacOS/AgentMail"
codesign --force --sign "$identity" --timestamp=none --options runtime --identifier "$identifier.host" "$helper"
codesign --force --sign "$identity" --timestamp=none --options runtime --identifier "$identifier" "$bundle"
codesign --verify --strict "$helper"
codesign --verify --deep --strict "$bundle"
test ! -e "$dest/Agent Mail.app" || mv "$dest/Agent Mail.app" "$work/previous.app"
if ! mv "$bundle" "$dest/"; then
    test ! -e "$work/previous.app" || mv "$work/previous.app" "$dest/Agent Mail.app"
    exit 1
fi
rm -rf "$work/Modules"
if [[ ! -e "$work/previous.app" ]]; then rmdir "$work"; fi
printf '%s\n' "$dest/Agent Mail.app"

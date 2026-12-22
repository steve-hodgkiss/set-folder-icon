#!/bin/zsh
# Builds "Set Folder Icon.app" into the given folder (default: ./build.noindex).
# Used by install.sh and by the Homebrew formula.
set -euo pipefail
cd "${0:A:h}"

OUT="${1:-build.noindex}"   # .noindex: keeps test builds out of Spotlight and Launchpad
VERSION="$(<VERSION)"
MIN_MACOS=13.0
# Build and sign in a temporary folder: iCloud Drive keeps adding file metadata
# that codesign rejects, so the finished app is copied to $OUT afterwards.
WORK="$(mktemp -d "${FIP_BUILD_TMP:-${TMPDIR:-/tmp}}/fip-build.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
APP="$WORK/Set Folder Icon.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "Building Set Folder Icon $VERSION…"
# Without a target the app would only open on this Mac's version of macOS or later.
swiftc -O -swift-version 5 -target "$(uname -m)-apple-macos$MIN_MACOS" -o "$APP/Contents/MacOS/SetFolderIcon" main.swift

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Set Folder Icon</string>
  <key>CFBundleDisplayName</key><string>Set Folder Icon</string>
  <!-- Kept from the app's earlier name, so settings and tag colours carry over. -->
  <key>CFBundleIdentifier</key><string>local.folder-icon-picker</string>
  <key>CFBundleExecutable</key><string>SetFolderIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>$MIN_MACOS</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

# The Quick Action travels inside the app, so a DMG install can add it to Finder on first launch.
ditto "Set Folder Icon.workflow" "$APP/Contents/Resources/Set Folder Icon.workflow"

# App icon: icon/AppIcon.icns (made by icon/make-icon.swift); the system folder icon if it's missing.
ICON=icon/AppIcon.icns
[[ -f $ICON ]] || ICON=/System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/GenericFolderIcon.icns
if [[ -f $ICON ]]; then
  cp "$ICON" "$APP/Contents/Resources/AppIcon.icns"
  /usr/libexec/PlistBuddy -c "Add :CFBundleIconFile string AppIcon" "$APP/Contents/Info.plist"
fi

# Ad-hoc signature with the hardened runtime (blocks code injection).
xattr -cr "$APP"
codesign --force --options runtime --sign - "$APP"

mkdir -p "$OUT"
rm -rf "$OUT/Set Folder Icon.app"
ditto --noextattr "$APP" "$OUT/Set Folder Icon.app"
codesign --verify "$OUT/Set Folder Icon.app"
echo "Built $OUT/Set Folder Icon.app"

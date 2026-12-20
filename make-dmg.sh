#!/bin/zsh
# Builds the app and packages it as SetFolderIcon-<version>.dmg next to this script: the app and a
# shortcut to Applications over a background (make-dmg-background.swift) showing where to drag it.
# Run it in Terminal: Finder lays out the window, and the first time macOS asks to let Terminal control Finder.
set -euo pipefail
cd "${0:A:h}"
NAME="Set Folder Icon"
VERSION=$(<VERSION)
DMG="SetFolderIcon-$VERSION.dmg"
MOUNT="/Volumes/$NAME"
if [[ -d $MOUNT ]]; then
  echo "Eject the “$NAME” disk that's already open, then run this again." >&2
  exit 1
fi

./build.sh
APP="build.noindex/$NAME.app"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/$NAME"
mkdir -p "$STAGE/.background"
ditto "$APP" "$STAGE/$NAME.app"
ln -s /Applications "$STAGE/Applications"
# The background at 1x and 2x, joined into one TIFF so it's sharp on Retina screens.
swift make-dmg-background.swift "$WORK/1x.png" 1
swift make-dmg-background.swift "$WORK/2x.png" 2
tiffutil -cathidpicheck "$WORK/1x.png" "$WORK/2x.png" -out "$STAGE/.background/background.tiff" 2>/dev/null

RW="$WORK/rw.dmg"
hdiutil create -quiet -volname "$NAME" -srcfolder "$STAGE" -fs HFS+ -format UDRW -ov "$RW"
# Finder has to see the disk to lay out its window, so this mount isn't hidden.
DEVICE=$(hdiutil attach -readwrite -noverify -noautoopen "$RW" 2>/dev/null | awk '/Apple_HFS/ {print $1}')
for _ in {1..30}; do   # wait (up to 15 seconds) for Finder to notice the disk
  [[ "$(osascript -e "tell application \"Finder\" to exists disk \"$NAME\"" 2>/dev/null)" == true ]] && break
  sleep 0.5
done
# The window: 640 × 400, no toolbar, big icons on either end of the background's arrow.
if ! osascript <<LAYOUT
tell application "Finder"
  tell disk "$NAME"
    open
    set current view of container window to icon view
    set toolbar visible of container window to false
    set statusbar visible of container window to false
    set bounds of container window to {200, 120, 840, 548}
    set viewOptions to icon view options of container window
    set arrangement of viewOptions to not arranged
    set icon size of viewOptions to 128
    set text size of viewOptions to 13
    set background picture of viewOptions to file ".background:background.tiff"
    set position of item "$NAME.app" of container window to {160, 175}
    set position of item "Applications" of container window to {480, 175}
    close
    open
    update without registering applications
    delay 2
    close
  end tell
end tell
LAYOUT
then
  echo "Couldn't lay out the window (is Terminal allowed to control Finder?). The DMG will still work." >&2
fi
# The disk's own icon is the app icon. Set last, once Finder has finished with the window:
# an icon set before the layout was gone from the finished DMG.
cp icon/AppIcon.icns "$MOUNT/.VolumeIcon.icns"
SetFile -a C "$MOUNT" || xattr -wx com.apple.FinderInfo "0000000000000000040000000000000000000000000000000000000000000000" "$MOUNT"
sync
if [[ -f "$MOUNT/.VolumeIcon.icns" ]] && GetFileInfo -a "$MOUNT" | grep -q C; then
  echo "Disk icon: set"
else
  echo "Warning: the disk's custom icon didn't take." >&2
fi
hdiutil detach -quiet "$DEVICE"
hdiutil convert -quiet "$RW" -format UDZO -imagekey zlib-level=9 -o "$WORK/$DMG"
codesign --force --sign - "$WORK/$DMG"
rm -f "$DMG"
ditto --noextattr "$WORK/$DMG" "$DMG"
# The test build isn't needed any more, and left behind it would show up in Spotlight.
rm -rf "$APP"
echo "Made $PWD/$DMG"

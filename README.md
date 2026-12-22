# Set Folder Icon

Change folder icons from Finder. Right-click a folder, choose **Quick Actions → Set Folder Icon…** and pick an icon.

![Set Folder Icon showing SF Symbol and emoji folders for a Recipes folder, with the Tags list open](docs/screenshot.png)

## Features

- **Library** shows icons from *iCloud Drive/Mac Icons* or another folder set in Settings.
- **Symbols & Emoji** puts an SF Symbol or emoji on a standard folder, the same as Finder's Customise Folder.
- **macOSicons** searches [macosicons.com](https://macosicons.com) and saves any icon you use to your library.
- **Create Emoji** (on the Symbols & Emoji tab) opens Apple's Image Playground to make a custom emoji for the folder. It needs no API key, but Apple sets a daily limit and makes the emoji on its servers, so your description is sent to Apple. The finished folder icon is saved to your library when you apply it. Its colour is part of the picture, so changing the folder's tags later doesn't recolour it. Apple's **Done** button sometimes doesn't respond, usually for the first emoji after you open the app. Click **Cancel** and create another, which usually works.
- **Generate** (on the macOSicons tab) uses macOSicons' AI to draw new folder icons from a description. It shows how many generations you have left before it runs, and saves the results to your library. Each icon uses one AI generation from your macOSicons plan.
- **Ideas** uses Apple Intelligence on your Mac to suggest other things to search for related to the folder name or search text.
- **Smart** search also finds related icons, so "car" finds "BMW". **Exact** matches names only. Switch between them in the Filters menu (or the Smart/Exact menu on the Library tab).
- **Tags** (top right) shows the folder's Finder tags. Click it to add or remove tags, as many as you like. Only the tags you click change. Symbol and emoji folders take the colour of the last selected tag.

Click an icon to preview it on the folder, then double-click or press Return to apply it. **Choose File…** uses any image and **Remove Icon** restores the standard folder (it only appears when the folder has a custom icon). Several folders can be changed at once.

The Settings menu (cog icon) has the API key, library folder and About.

## Requirements

- macOS 13 or later. Ideas and Smart library search need macOS 26 with Apple Intelligence. Create Emoji needs macOS 27 with Apple Intelligence.
- Xcode Command Line Tools (`xcode-select --install`)
- For online search, a free [macOSicons](https://macosicons.com) account and API key

Previously called Folder Icon Picker. If you installed it under that name, `brew upgrade` moves you across, and the old `folder-icon-picker` command still works for now.

## Install

### Download

Download **SetFolderIcon-<version>.dmg** from the [latest release](https://github.com/steve-hodgkiss/set-folder-icon/releases/latest), open it and drag the app into Applications. It's for Apple silicon Macs (M1 or later); on an Intel Mac, use Homebrew. Open the app once: it adds the Quick Action to Finder.

The app isn't notarised by Apple, so the first time macOS says it can't check it for malicious software. Click **Done**, then go to **System Settings → Privacy & Security**, scroll down and click **Open Anyway**. You only need to do this once per version.

### Homebrew

No security prompt, and updates with one command:

```bash
brew install steve-hodgkiss/tap/set-folder-icon
set-folder-icon setup
```

`setup` copies the app to `~/Applications` (the Applications folder inside your home folder, not the main one) and adds the Quick Action to Finder. To update:

```bash
brew upgrade set-folder-icon && set-folder-icon setup
```

### From source

```bash
git clone https://github.com/steve-hodgkiss/set-folder-icon.git
cd set-folder-icon
./install.sh
```

Homebrew and source installs build the app on your Mac, so there's no security prompt or admin password. If the Quick Action is missing, relaunch Finder by Option-right-clicking it in the Dock.

### API key

Choose **macOSicons API Key…** from the Settings menu and paste the key from your macosicons.com account. The key is stored in your login Keychain.

After an update macOS may ask for your Mac login password to read the key. Click **Always Allow**. Each build is signed locally, so the Keychain treats it as a new app.

To save your monthly allowance, online searches only run on the macOSicons tab, after you stop typing, and aren't repeated. The macOSicons tab shows how many searches and AI icons you have left this month. Hover over a bar to see when they reset.

## Command line

```bash
set-folder-icon <folder>...                         # open the picker
set-folder-icon --apply <image> <folder>...         # set an image
set-folder-icon --symbol car.fill [--colour red] <folder>...
set-folder-icon --emoji 🍕 [--colour green] <folder>...
set-folder-icon --remove <folder>...                # back to the standard icon
set-folder-icon --suggest <folder> [search]         # show ideas, symbols and emoji
```

## How symbols and emoji are stored

macOS 26 stores them in an extended attribute on the folder (`com.apple.icon.folder#S`, e.g. `{"sym":"car.fill"}`). The colour comes from the folder's colour tag. This isn't documented by Apple and may change in a future macOS. Older Macs show a standard folder.

Newer versions of macOS don't let other apps read your tag colours. Right-click a tag in the app to set its colour to match Finder. You only need to do this once.

## Security

- No admin rights, no background process, hardened runtime.
- The API key stays in the Keychain and is only sent to `api.macosicons.com`.
- Downloads are https only, size-limited, and checked to be real images before they're saved.
- Files are only written to your library folder. System folders and app bundles are refused.
- Apple Intelligence suggestions are only used as search text and are checked against real symbol names, emoji and file names.

## Uninstall

```bash
set-folder-icon unsetup
brew uninstall set-folder-icon    # Homebrew only
security delete-generic-password -s FolderIconPicker -a macosicons-api-key
```

## Licence

MIT – see [LICENSE](LICENSE). Not affiliated with Apple or macOSicons.

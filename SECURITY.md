# Security

## Reporting a problem

If you've found a security problem, please don't open an issue. Use
[Report a vulnerability](https://github.com/steve-hodgkiss/set-folder-icon/security/advisories/new)
so it stays private until it's fixed.

Fixes go into the latest version only, so check you're up to date first.

## What it can get at on your Mac

Set Folder Icon uses the Hardened Runtime and doesn't need admin rights. It isn't sandboxed, so it can
reach the same files you can. Nothing runs in the background.

It writes to:

- the folders you choose, to set or remove the icon and tags. System folders, the main Applications
  folder and app bundles are refused.
- your icon library, when you use an online icon, a generated icon or a Genmoji. Existing files are never
  replaced.
- `~/Library/Services`, for the Finder Quick Action, along with the setting that shows it in Finder's menu.
- its own settings, and a temporary folder for previews.

If you install with Homebrew or from source, the app is also copied to `~/Applications`.

## What it sends

Online search and Generate use [macOSicons](https://macosicons.com), and only if you've added an API key.

- A search sends the text in the search box, which starts as the folder's name.
- Generate sends the description you type.
- The API key is kept in your login Keychain and only sent to `api.macosicons.com`, never to another site
  it's redirected to.

Ideas and Smart library search use Apple Intelligence on your Mac. Genmoji are made by macOS, not by this
app, so Apple's privacy terms apply to those.

## What it accepts from the internet

- Only https addresses are used. Local network names and plain IP addresses are refused, including in
  redirects.
- Icons can be up to 25 MB, and 4096 pixels on each side.
- Downloads are recognised by their contents rather than their name, and have to open as an image before
  they're saved.
- File names are cleaned up, and nothing is saved outside your icon library.

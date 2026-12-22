// Set Folder Icon
// Pick an icon for one or more folders from your "Mac Icons" iCloud folder or from
// macOSicons.com, save downloads into "Mac Icons", and apply it. No admin rights needed.
// Apple Intelligence (on-device) suggests search ideas from the folder's name.
//
// Usage:
//   SetFolderIcon <folder>...                 open the picker for these folders
//   SetFolderIcon --apply <image> <folder>... set an icon without the UI
//   SetFolderIcon --remove <folder>...        remove custom icons without the UI
//   SetFolderIcon --suggest <folder>          print Apple Intelligence search ideas

import AppKit
import Security
#if canImport(FoundationModels)
import FoundationModels
#endif
// Custom emoji need the macOS 27 SDK (Image Playground 198); older ones build without them.
#if canImport(ImagePlayground, _version: 198)
import ImagePlayground
#endif

// MARK: - Settings

let defaultIconsDir = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Mobile Documents/com~apple~CloudDocs/Mac Icons", isDirectory: true)
/// The icon library: iCloud Drive/Mac Icons unless another folder was chosen in settings.
/// A chosen folder is checked like any target folder (real, not a package or system location).
var iconsDir: URL {
    if let path = UserDefaults.standard.string(forKey: "libraryPath"), let folder = validFolders([path]).first {
        return folder
    }
    return defaultIconsDir
}
var isCustomLibrary: Bool { iconsDir.standardizedFileURL != defaultIconsDir.standardizedFileURL }
let imageExtensions: Set<String> = ["icns", "png", "jpg", "jpeg", "ico", "heic", "tif", "tiff", "gif", "webp"]
let searchEndpoint = URL(string: "https://api.macosicons.com/api/v1/search")!
let usageEndpoint = URL(string: "https://api.macosicons.com/api/v1/usage")!
let generateEndpoint = URL(string: "https://api.macosicons.com/api/v1/editor/generate")!

/// Safety limits for anything that comes from the internet or disk.
enum Limits {
    static let apiResponseBytes = 2_000_000
    static let thumbnailBytes = 3_000_000
    static let iconBytes = 25_000_000
    static let localFileBytes = 40_000_000
    static let maxPixels = 4096          // per side, per image representation
    static let requestTimeout: TimeInterval = 20
    static let downloadTimeout: TimeInterval = 90
}

struct AppError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

// MARK: - Network safety

/// Only plain public https addresses: no local network, IP literals, odd ports or credentials.
func isSafeRemoteURL(_ url: URL) -> Bool {
    guard url.scheme?.lowercased() == "https",
          let host = url.host?.lowercased(), host.contains("."),
          url.user == nil, url.password == nil,
          url.port == nil || url.port == 443 else { return false }
    let blockedSuffixes = [".local", ".localhost", ".internal", ".lan", ".home", ".home.arpa", ".corp"]
    if host == "localhost" || blockedSuffixes.contains(where: host.hasSuffix) { return false }
    if host.contains(":") || host.hasPrefix("[") { return false }                      // IPv6 literal
    if host.split(separator: ".").allSatisfy({ Int($0) != nil }) { return false }      // IPv4 literal
    return true
}

/// Refuses redirects to unsafe addresses, and never lets the API key follow a redirect off-site.
final class RedirectGuard: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        guard let url = request.url, isSafeRemoteURL(url) else { return completionHandler(nil) }
        let carriesKey = task.originalRequest?.value(forHTTPHeaderField: "x-api-key") != nil
        if carriesKey && url.host?.lowercased() != searchEndpoint.host { return completionHandler(nil) }
        completionHandler(request)
    }
}

/// Ephemeral session: no cookies, no disk cache, strict timeouts.
let network: URLSession = {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = Limits.requestTimeout
    config.timeoutIntervalForResource = Limits.downloadTimeout
    config.httpCookieStorage = nil
    config.httpShouldSetCookies = false
    config.urlCache = nil
    config.tlsMinimumSupportedProtocolVersion = .TLSv12
    return URLSession(configuration: config, delegate: RedirectGuard(), delegateQueue: nil)
}()

/// AI generation can take a minute or two, so it gets longer timeouts.
let slowNetwork: URLSession = {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 180
    config.timeoutIntervalForResource = 240
    config.httpCookieStorage = nil
    config.httpShouldSetCookies = false
    config.urlCache = nil
    config.tlsMinimumSupportedProtocolVersion = .TLSv12
    return URLSession(configuration: config, delegate: RedirectGuard(), delegateQueue: nil)
}()

/// Download with a hard size cap, so a bad or huge response can't exhaust memory.
func fetch(_ request: URLRequest, maxBytes: Int, session: URLSession = network) async throws -> (Data, Int) {
    guard let url = request.url, isSafeRemoteURL(url) else { throw AppError("Blocked an unsafe web address.") }
    let (bytes, response) = try await session.bytes(for: request)
    let status = (response as? HTTPURLResponse)?.statusCode ?? 0
    if response.expectedContentLength > Int64(maxBytes) { throw AppError("The download was too large.") }
    var data = Data()
    data.reserveCapacity(min(max(Int(response.expectedContentLength), 0), maxBytes))
    var chunk = [UInt8]()
    chunk.reserveCapacity(65_536)
    for try await byte in bytes {
        chunk.append(byte)
        if chunk.count == 65_536 {
            data.append(contentsOf: chunk); chunk.removeAll(keepingCapacity: true)
            if data.count > maxBytes { throw AppError("The download was too large.") }
        }
    }
    data.append(contentsOf: chunk)
    if data.count > maxBytes { throw AppError("The download was too large.") }
    return (data, status)
}

// MARK: - Image safety

enum ImageKind: String { case icns, png, jpg, gif, webp, tiff, heic }

/// Identify an image by its first bytes rather than trusting a URL or file name.
func imageKind(of data: Data) -> ImageKind? {
    let b = [UInt8](data.prefix(12))
    func starts(_ sig: [UInt8], at offset: Int = 0) -> Bool {
        b.count >= offset + sig.count && Array(b[offset..<offset + sig.count]) == sig
    }
    if starts([0x69, 0x63, 0x6E, 0x73]) { return .icns }                        // "icns"
    if starts([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) { return .png }
    if starts([0xFF, 0xD8, 0xFF]) { return .jpg }
    if starts([0x47, 0x49, 0x46, 0x38]) { return .gif }
    if starts([0x52, 0x49, 0x46, 0x46]) && starts([0x57, 0x45, 0x42, 0x50], at: 8) { return .webp }
    if starts([0x49, 0x49, 0x2A, 0x00]) || starts([0x4D, 0x4D, 0x00, 0x2A]) { return .tiff }
    if starts([0x66, 0x74, 0x79, 0x70], at: 4) { return .heic }                 // ISO media "ftyp"
    return nil
}

/// Decode only recognised image formats with sane dimensions.
func safeImage(from data: Data) -> NSImage? {
    guard imageKind(of: data) != nil, let image = NSImage(data: data) else { return nil }
    return isSaneImage(image) ? image : nil
}

func isSaneImage(_ image: NSImage) -> Bool {
    !image.representations.isEmpty && image.representations.allSatisfy {
        $0.pixelsWide <= Limits.maxPixels && $0.pixelsHigh <= Limits.maxPixels
    }
}

/// Load a local image file, skipping anything unexpectedly huge or not really an image.
func safeImage(at url: URL) -> NSImage? {
    let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
    guard size <= Limits.localFileBytes else { return nil }
    if url.pathExtension.lowercased() == "ico" {           // .ico has no strong signature
        guard let image = NSImage(contentsOf: url) else { return nil }
        return isSaneImage(image) ? image : nil
    }
    guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return nil }
    return safeImage(from: data)
}

// MARK: - Folders

/// Accept only real, existing folders: not app bundles or other packages, not system locations.
func validFolders(_ paths: [String]) -> [URL] {
    let blockedRoots = ["/System", "/Library", "/bin", "/sbin", "/usr", "/private/var/db", "/Applications"]
    return paths.compactMap { path -> URL? in
        guard path.hasPrefix("/") else { return nil }
        let url = URL(fileURLWithPath: path).standardizedFileURL
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue,
              !NSWorkspace.shared.isFilePackage(atPath: url.path) else { return nil }
        let resolved = url.resolvingSymlinksInPath().path
        if url.path == "/" || blockedRoots.contains(where: { resolved == $0 || resolved.hasPrefix($0 + "/") }) {
            return nil
        }
        return url
    }
}

@discardableResult
/// macOS stretches a non-square icon to fill a square, so centre it on a square canvas first,
/// keeping its proportions (e.g. 1000×815 folder images from macOSicons' AI generator).
func squared(_ image: NSImage) -> NSImage {
    let px = image.representations.map { CGSize(width: $0.pixelsWide, height: $0.pixelsHigh) }
        .max { $0.width * $0.height < $1.width * $1.height } ?? image.size
    let w = px.width > 0 ? px.width : image.size.width, h = px.height > 0 ? px.height : image.size.height
    guard w > 0, h > 0, abs(w - h) > 1 else { return image }
    let side = Int(min(max(w, h), 1024))
    guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: side, pixelsHigh: side, bitsPerSample: 8,
                                     samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                     bytesPerRow: 0, bitsPerPixel: 0) else { return image }
    let k = CGFloat(side) / max(w, h)
    let rect = NSRect(x: (CGFloat(side) - w * k) / 2, y: (CGFloat(side) - h * k) / 2, width: w * k, height: h * k)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current?.imageInterpolation = .high
    image.draw(in: rect)
    NSGraphicsContext.restoreGraphicsState()
    let result = NSImage(size: NSSize(width: side, height: side))
    result.addRepresentation(rep)
    return result
}

func setIcon(_ image: NSImage?, on folders: [URL]) -> [String] {
    var failures: [String] = []
    let image = image.map(squared)
    for folder in folders {
        clearDecoration(on: folder)   // an image icon (or removing the icon) replaces any symbol or emoji
        if NSWorkspace.shared.setIcon(image, forFile: folder.path, options: []) {
            NSWorkspace.shared.noteFileSystemChanged(folder.path)
        } else {
            failures.append(folder.lastPathComponent)
        }
    }
    return failures
}

// MARK: - Symbol & emoji folders (the same settings as Finder's Customise Folder)
//
// macOS 26 stores these in an extended attribute, com.apple.icon.folder#S, holding JSON such as
// {"sym":"car.fill"} or {"emoji":"🍕"}, plus the "has custom icon" Finder flag. The folder's colour
// comes from its colour tag. None of this is a documented API, so a future macOS could change it.

struct FolderDecoration: Hashable {
    enum Kind: String { case sym, emoji }
    let kind: Kind
    let value: String

    /// Only real SF Symbol names (checked against the system) and single emoji are accepted.
    init?(symbol name: String) {
        let name = name.trimmingCharacters(in: .whitespaces).lowercased()
        guard (1...60).contains(name.count),
              name.unicodeScalars.allSatisfy({ CharacterSet.lowercaseLetters.union(.decimalDigits).union(CharacterSet(charactersIn: ".")).contains($0) && $0.isASCII }),
              NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil else { return nil }
        kind = .sym; value = name
    }
    init?(emoji text: String) {
        let text = text.trimmingCharacters(in: .whitespaces)
        guard text.count == 1, text.unicodeScalars.count <= 12,
              let first = text.unicodeScalars.first, first.properties.isEmoji,
              first.properties.isEmojiPresentation || text.unicodeScalars.contains("\u{FE0F}") else { return nil }
        kind = .emoji; value = text
    }
    /// A symbol name, preferring the filled style Finder uses (e.g. "car" → "car.fill").
    static func bestSymbol(_ name: String) -> FolderDecoration? {
        FolderDecoration(symbol: name.hasSuffix(".fill") ? name : name + ".fill") ?? FolderDecoration(symbol: name)
    }
    /// "car.fill" for symbols; the Unicode name ("Slice of pizza") for emoji.
    var displayName: String {
        let words: String
        if kind == .emoji {
            guard let name = value.unicodeScalars.first?.properties.name else { return value }
            words = name.lowercased()
        } else {
            // "document.viewfinder.fill" → "Document viewfinder"
            words = value.split(separator: ".").filter { $0 != "fill" }.joined(separator: " ")
        }
        return words.prefix(1).uppercased() + words.dropFirst()
    }
    var json: Data { (try? JSONSerialization.data(withJSONObject: [kind.rawValue: value])) ?? Data() }
}

/// Finder's colour tags. The number is the tag's colour; the folder takes that colour.
enum FolderColour: Int, CaseIterable {
    case none = 0, grey, green, purple, blue, yellow, red, orange
    var name: String { ["None", "Grey", "Green", "Purple", "Blue", "Yellow", "Red", "Orange"][rawValue] }
    var color: NSColor { [.secondaryLabelColor, .systemGray, .systemGreen, .systemPurple, .systemBlue, .systemYellow, .systemRed, .systemOrange][rawValue] }
    /// The exact tag added for this colour: one of your Finder favourite tags if it has this
    /// colour's name (e.g. "Grey" or "Gray"), otherwise Finder's standard name.
    var tagName: String {
        let favourites = (CFPreferencesCopyAppValue("FavoriteTagNames" as CFString, "com.apple.finder" as CFString) as? [String]) ?? []
        let names = rawValue == 1 ? ["grey", "gray"] : [name.lowercased()]
        return favourites.first { names.contains($0.lowercased()) } ?? name
    }
    init?(name: String) {
        guard let c = FolderColour.allCases.first(where: { $0.name.lowercased() == name.lowercased() || (name.lowercased() == "gray" && $0 == .grey) }) else { return nil }
        self = c
    }
}

let decorationAttribute = "com.apple.icon.folder#S"
let finderInfoAttribute = "com.apple.FinderInfo"
let tagsAttribute = "com.apple.metadata:_kMDItemUserTags"

func readAttribute(_ name: String, of url: URL) -> Data? {
    let size = getxattr(url.path, name, nil, 0, 0, 0)
    guard size > 0, size <= 65_536 else { return nil }
    var data = Data(count: size)
    let read = data.withUnsafeMutableBytes { getxattr(url.path, name, $0.baseAddress, size, 0, 0) }
    return read == size ? data : nil
}
@discardableResult
func writeAttribute(_ name: String, _ data: Data, to url: URL) -> Bool {
    data.withUnsafeBytes { setxattr(url.path, name, $0.baseAddress, data.count, 0, 0) } == 0
}

/// Set or clear the classic "has custom icon" Finder flag, keeping the rest of FinderInfo.
func setCustomIconFlag(_ on: Bool, on url: URL) -> Bool {
    var info = readAttribute(finderInfoAttribute, of: url) ?? Data(count: 32)
    guard info.count == 32 else { return false }
    if on { info[8] |= 0x04 } else { info[8] &= ~0x04 }
    if info.allSatisfy({ $0 == 0 }) { removexattr(url.path, finderInfoAttribute, 0); return true }
    return writeAttribute(finderInfoAttribute, info, to: url)
}

/// For DMG installs: the first time the app runs, add its Quick Action to Finder, as `set-folder-icon setup` does.
/// Returns true if it was added now. An existing Quick Action is left alone.
func installQuickActionIfNeeded() -> Bool {
    let fm = FileManager.default
    let dest = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Services/Set Folder Icon.workflow")
    guard !fm.fileExists(atPath: dest.path),
          let source = Bundle.main.url(forResource: "Set Folder Icon", withExtension: "workflow") else { return false }
    do {
        try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.copyItem(at: source, to: dest)
    } catch { return false }
    // Show it in Finder's right-click Quick Actions menu and preview pane.
    let key = "(null) - Set Folder Icon\u{2026} - runWorkflowAsService"
    var status = (CFPreferencesCopyAppValue("NSServicesStatus" as CFString, "pbs" as CFString) as? [String: Any]) ?? [:]
    status[key] = ["presentation_modes": ["ContextMenu": true, "FinderPreview": true, "ServicesMenu": true, "TouchBar": true]]
    CFPreferencesSetAppValue("NSServicesStatus" as CFString, status as CFDictionary, "pbs" as CFString)
    CFPreferencesAppSynchronize("pbs" as CFString)
    let update = Process()
    update.executableURL = URL(fileURLWithPath: "/System/Library/CoreServices/pbs")
    update.arguments = ["-update"]
    try? update.run()
    return true
}

/// Whether a folder has its own icon: an image, or a symbol or emoji, set by Finder or by us.
func hasCustomIcon(_ url: URL) -> Bool {
    if let info = readAttribute(finderInfoAttribute, of: url), info.count == 32, info[8] & 0x04 != 0 { return true }
    return readAttribute(decorationAttribute, of: url) != nil
        || FileManager.default.fileExists(atPath: url.appendingPathComponent("Icon\r").path)
}

/// Remove a symbol or emoji set by Finder or by us. Leaves image icons and tags alone.
func clearDecoration(on url: URL) {
    guard readAttribute(decorationAttribute, of: url) != nil else { return }
    removexattr(url.path, decorationAttribute, 0)
    _ = setCustomIconFlag(false, on: url)
}

/// Give a folder a Finder colour by swapping its colour tag (Grey, Green, …). Other tags are kept.
func setColourTag(_ colour: FolderColour, on url: URL) -> Bool {
    var tags: [String] = []
    if let data = readAttribute(tagsAttribute, of: url),
       let list = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String] {
        tags = list
    }
    let colourNames = Set(FolderColour.allCases.dropFirst().map { $0.name.lowercased() } + ["gray"])
    tags.removeAll { colourNames.contains(String($0.split(separator: "\n").first ?? "").lowercased()) }
    if colour != .none { tags.append("\(colour.tagName)\n\(colour.rawValue)") }
    if tags.isEmpty { removexattr(url.path, tagsAttribute, 0); return true }
    guard let data = try? PropertyListSerialization.data(fromPropertyList: tags, format: .binary, options: 0) else { return false }
    return writeAttribute(tagsAttribute, data, to: url)
}

/// A folder's tags as stored ("Name\nColour").
func tagEntries(of url: URL) -> [String] {
    guard let data = readAttribute(tagsAttribute, of: url),
          let list = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String] else { return [] }
    return list
}
func tagName(_ entry: String) -> String { String(entry.split(separator: "\n", omittingEmptySubsequences: false).first ?? "") }

/// Add and remove tags by name, keeping the folder's other tags.
func updateTags(on url: URL, adding: [String], removing: Set<String>) -> Bool {
    let drop = Set((Array(removing) + adding).map { $0.lowercased() })
    var list = tagEntries(of: url).filter { !drop.contains(tagName($0).lowercased()) }
    list += adding.map { "\($0)\n\(TagColours.colour(for: $0).rawValue)" }
    defer { NSWorkspace.shared.noteFileSystemChanged(url.path) }
    if list.isEmpty { removexattr(url.path, tagsAttribute, 0); return true }
    guard let data = try? PropertyListSerialization.data(fromPropertyList: list, format: .binary, options: 0) else { return false }
    return writeAttribute(tagsAttribute, data, to: url)
}

/// Your Finder tags, in Finder's order.
func finderFavouriteTags() -> [String] {
    // FIP_TAGS="Red,Orange" replaces them, for screenshots and testing.
    if let override = ProcessInfo.processInfo.environment["FIP_TAGS"] {
        return override.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
    return ((CFPreferencesCopyAppValue("FavoriteTagNames" as CFString, "com.apple.finder" as CFString) as? [String]) ?? [])
        .filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
}

/// Tag colours. Finder keeps these in a private iCloud store other apps can't read, so you set
/// them once here to match Finder. Tags named after a colour ("Orange") default to that colour.
enum TagColours {
    static let key = "tagColours"
    static func colour(for name: String) -> FolderColour {
        if let raw = (UserDefaults.standard.dictionary(forKey: key) as? [String: Int])?[name],
           let c = FolderColour(rawValue: raw) { return c }
        return FolderColour(name: name) ?? .none
    }
    static func set(_ colour: FolderColour, for name: String) {
        var all = (UserDefaults.standard.dictionary(forKey: key) as? [String: Int]) ?? [:]
        all[name] = colour.rawValue
        UserDefaults.standard.set(all, forKey: key)
    }
}

/// Show a symbol or emoji on folders, like Finder's Customise Folder. Any image icon is removed first.
/// `colour` nil leaves the folders' tags as they are.
@discardableResult
func decorate(_ folders: [URL], with decoration: FolderDecoration, colour: FolderColour?) -> [String] {
    var failures: [String] = []
    for folder in folders {
        if readAttribute("com.apple.ResourceFork", of: folder) != nil || FileManager.default.fileExists(atPath: folder.appendingPathComponent("Icon\r").path) {
            NSWorkspace.shared.setIcon(nil, forFile: folder.path, options: [])   // an image icon would hide the symbol
        }
        let ok = writeAttribute(decorationAttribute, decoration.json, to: folder)
            && setCustomIconFlag(true, on: folder)
            && (colour.map { setColourTag($0, on: folder) } ?? true)
        if ok { NSWorkspace.shared.noteFileSystemChanged(folder.path) } else { failures.append(folder.lastPathComponent) }
    }
    return failures
}

/// Previews drawn by macOS itself: a scratch folder is given the same settings, and its icon is captured.
@MainActor
enum DecorationPreviews {
    static let dir = FileManager.default.temporaryDirectory
        .appendingPathComponent("SetFolderIcon-previews-\(ProcessInfo.processInfo.processIdentifier)", isDirectory: true)
    static var counter = 0

    /// A folder in this colour with a symbol or emoji on it, or a plain one if `decoration` is nil.
    static func image(for decoration: FolderDecoration?, colour: FolderColour, side: CGFloat = 256) -> NSImage? {
        counter += 1   // a new folder each time, so macOS never shows a cached icon
        let folder = dir.appendingPathComponent("p\(counter)", isDirectory: true)
        guard (try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)) != nil,
              decoration.map({ decorate([folder], with: $0, colour: colour).isEmpty }) ?? plainFolder(folder, colour: colour) else { return nil }
        let icon = NSWorkspace.shared.icon(forFile: folder.path)
        let size = NSSize(width: side, height: side)
        let image = NSImage(size: size)   // draw now, so the preview doesn't depend on the scratch folder
        image.lockFocus()
        icon.draw(in: NSRect(origin: .zero, size: size))
        image.unlockFocus()
        try? FileManager.default.removeItem(at: folder)
        return image
    }
    /// macOS only draws a folder in its tag's colour if it has a symbol or emoji; a space counts, and shows nothing.
    private static func plainFolder(_ folder: URL, colour: FolderColour) -> Bool {
        guard colour != .none else { return true }
        return writeAttribute(decorationAttribute, Data(#"{"emoji":" "}"#.utf8), to: folder)
            && setCustomIconFlag(true, on: folder) && setColourTag(colour, on: folder)
    }
    static func cleanUp() { try? FileManager.default.removeItem(at: dir) }

    /// Remove preview folders left by earlier runs that didn't quit normally (their process is gone).
    static func removeStale() {
        let temp = FileManager.default.temporaryDirectory
        for url in (try? FileManager.default.contentsOfDirectory(at: temp, includingPropertiesForKeys: nil)) ?? [] {
            let name = url.lastPathComponent
            guard name.hasPrefix("SetFolderIcon-previews-"),
                  let pid = Int32(name.dropFirst("SetFolderIcon-previews-".count)),
                  pid != ProcessInfo.processInfo.processIdentifier, kill(pid, 0) != 0 else { continue }
            try? FileManager.default.removeItem(at: url)
        }
    }
}

// MARK: - Custom emoji (Apple Intelligence's Image Playground)

/// The largest picture in an image file. A custom emoji holds the same picture at several sizes.
func largestImage(in data: Data) -> CGImage? {
    guard data.count <= Limits.iconBytes, let source = CGImageSourceCreateWithData(data as CFData, nil) else { return nil }
    return (0..<min(CGImageSourceGetCount(source), 32))
        .filter {
            let info = CGImageSourceCopyPropertiesAtIndex(source, $0, nil) as? [CFString: Any]
            return [kCGImagePropertyPixelWidth, kCGImagePropertyPixelHeight].allSatisfy {
                (1...Limits.maxPixels).contains(info?[$0] as? Int ?? 0)
            }
        }
        .compactMap { CGImageSourceCreateImageAtIndex(source, $0, nil) }
        .max { $0.width < $1.width }
}

/// A folder in the given colour with a custom emoji on the front. macOS can only store standard emoji
/// on a folder, so this is drawn as a picture, `side` pixels square.
@MainActor
func folderImage(withEmoji emoji: CGImage, colour: FolderColour, side: Int) -> NSBitmapImageRep? {
    let S = CGFloat(side)
    let folder = DecorationPreviews.image(for: nil, colour: colour, side: S) ?? NSWorkspace.shared.icon(for: .folder)
    guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: side, pixelsHigh: side, bitsPerSample: 8,
                                     samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                     bytesPerRow: 0, bitsPerPixel: 0) else { return nil }
    let k = S * 0.46 / CGFloat(max(emoji.width, emoji.height))
    let size = NSSize(width: CGFloat(emoji.width) * k, height: CGFloat(emoji.height) * k)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current?.imageInterpolation = .high
    folder.draw(in: NSRect(x: 0, y: 0, width: S, height: S))
    NSImage(cgImage: emoji, size: size).draw(in: NSRect(x: (S - size.width) / 2, y: S * 0.445 - size.height / 2,
                                                        width: size.width, height: size.height))
    NSGraphicsContext.restoreGraphicsState()
    return rep
}

/// Whether this Mac can make custom emoji: macOS 27 with Apple Intelligence on.
@MainActor
var canCreateEmoji: Bool {
    #if canImport(ImagePlayground, _version: 198)
    if #available(macOS 27.0, *) { return ImagePlaygroundViewController.isAvailable }
    #endif
    return false
}

/// Opens a view controller as a sheet on a window that has no view controller of its own.
@MainActor
final class SheetHost: NSViewController {
    override func loadView() { view = NSView(frame: .zero) }

    func present(_ sheet: NSViewController, in window: NSWindow) {
        window.contentView?.addSubview(view)
        presentAsSheet(sheet)
    }

    /// Close the sheet, then call `done` once it has gone. Our view stays in the window until then.
    func close(_ sheet: NSViewController, done: @escaping () -> Void) {
        let sheetWindow = sheet.isViewLoaded ? sheet.view.window : nil
        if presentedViewControllers?.contains(sheet) == true { dismiss(sheet) }
        Task { @MainActor in
            for _ in 0..<20 where sheetWindow?.isVisible == true { try? await Task.sleep(nanoseconds: 50_000_000) }
            if let sheetWindow, sheetWindow.isVisible {   // still there after a second: close it directly
                sheetWindow.sheetParent?.endSheet(sheetWindow)
                sheetWindow.orderOut(nil)
            }
            self.view.removeFromSuperview()
            done()
        }
    }
}

#if canImport(ImagePlayground, _version: 198)
/// Shows Apple's Image Playground window for one custom emoji.
@available(macOS 27.0, *)
@MainActor
final class EmojiMaker: NSObject, ImagePlaygroundViewController.Delegate {
    /// Apple's window opens as a sheet from a view controller; this one's empty view sits in our window.
    private let host = SheetHost()
    private var finish: ((_ emoji: Data?, _ name: String?) -> Void)?

    /// `finish` gets the emoji and its description, or nil if cancelled.
    func open(for subject: String, in window: NSWindow, finish: @escaping (Data?, String?) -> Void) {
        self.finish = finish
        let playground = ImagePlaygroundViewController()
        playground.delegate = self
        playground.concepts = subject.isEmpty ? [] : [.text(subject)]
        playground.allowedGenerationStyles = [.emoji]
        playground.selectedGenerationStyle = .emoji
        var options = ImagePlaygroundOptions()
        options.personalization = .disabled   // no people from Photos
        playground.options = options
        host.present(playground, in: window)
    }

    private func close(_ playground: ImagePlaygroundViewController, _ emoji: Data?, _ name: String?) {
        // Always close, even on a second click, but hand over the result only once.
        let finish = self.finish
        self.finish = nil
        host.close(playground) { finish?(emoji, name) }
    }
    func imagePlaygroundViewController(_ playground: ImagePlaygroundViewController, didCreate glyph: NSAdaptiveImageGlyph) {
        close(playground, glyph.imageContent, glyph.contentDescription)
    }
    func imagePlaygroundViewController(_ playground: ImagePlaygroundViewController, didCreateImageAt url: URL) {
        close(playground, (try? Data(contentsOf: url)) ?? Data(), nil)
    }
    func imagePlaygroundViewControllerDidCancel(_ playground: ImagePlaygroundViewController) { close(playground, nil, nil) }
}
#endif

/// Turn a folder name like "01 - Projects_2025" into a search term like "Projects".
func searchTerm(for folder: URL) -> String {
    folder.lastPathComponent
        .replacingOccurrences(of: "_", with: " ")
        .components(separatedBy: CharacterSet.letters.inverted)
        .filter { !$0.isEmpty }
        .joined(separator: " ")
}

/// Make a remote icon name safe to use as a file name: no path separators, control
/// characters or leading dots, and a sensible length.
func safeFileName(_ name: String) -> String {
    let unsafe = CharacterSet(charactersIn: "/:\\").union(.controlCharacters).union(.illegalCharacters)
    var cleaned = name.unicodeScalars.map { unsafe.contains($0) ? " " : String($0) }.joined()
    cleaned = cleaned.split(separator: " ", omittingEmptySubsequences: true).joined(separator: " ")
    cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: ".-")))
    if cleaned.isEmpty { cleaned = "Icon" }
    return String(cleaned.prefix(80))
}

/// Save a downloaded icon into Mac Icons. Never overwrites or follows an existing file or
/// link, and refuses to write anywhere outside the Mac Icons folder.
func saveToLibrary(_ data: Data, name: String, kind: ImageKind) throws -> URL {
    try FileManager.default.createDirectory(at: iconsDir, withIntermediateDirectories: true)
    let base = safeFileName(name)
    let dir = iconsDir.standardizedFileURL
    for n in 1...200 {
        let fileName = n == 1 ? "\(base).\(kind.rawValue)" : "\(base) \(n).\(kind.rawValue)"
        let url = dir.appendingPathComponent(fileName).standardizedFileURL
        guard url.deletingLastPathComponent().path == dir.path else { throw AppError("Unsafe file name.") }
        if let existing = try? Data(contentsOf: url), existing == data { return url }
        do {
            try data.write(to: url, options: .withoutOverwriting)   // O_EXCL: fails if anything is there
            return url
        } catch CocoaError.fileWriteFileExists {
            continue
        }
    }
    throw AppError("Couldn’t find a free file name in \(iconsDir.lastPathComponent).")
}

// MARK: - Apple Intelligence suggestions (runs on-device)

/// Ask the on-device Apple Intelligence model for icon search terms that suit a folder.
/// Returns [] if Apple Intelligence is off, unsupported or still downloading.
/// The reply is only ever used as search text, never as a command or file path.
func suggestSearchTerms(for folder: URL, searchedFor query: String? = nil) async -> [String] {
    #if canImport(FoundationModels)
    if #available(macOS 26.0, *) {
        let model = SystemLanguageModel(guardrails: .permissiveContentTransformations)
        guard case .available = model.availability else { return [] }
        let session = LanguageModelSession(model: model, instructions: """
            You help someone pick an icon for a folder on their Mac. Given the folder's name, \
            suggest 6 short search terms (1 or 2 words each) for an icon library of app and folder icons. \
            Think about what the folder probably contains and the objects or symbols that represent it, \
            rather than just repeating the words of the name. \
            Put the best match first. Reply with only the terms, separated by commas.
            """)
        let name = String(folder.lastPathComponent.prefix(100))
        let parent = String(folder.deletingLastPathComponent().lastPathComponent.prefix(100))
        var prompt = "Folder name: \(name)\nInside folder: \(parent)"
        if let query = query.flatMap({ cleanText($0, max: 100) }) {
            // The person typed their own search: base the ideas on that alone, not the folder name,
            // or the folder name dominates and the ideas never change.
            prompt = "Instead of a folder name, they searched for: \(query)\n"
                + "Suggest 6 different search terms for icons of the same subject: other words for it, "
                + "related objects and symbols. Don't repeat the search itself."
        }
        guard let reply = try? await session.respond(to: prompt) else { return [] }
        return parseTerms(reply.content)
    }
    #endif
    return []
}

/// The SF Symbols keyword index that ships with macOS (the same data behind SF Symbols search),
/// read once. Maps each symbol name to its search keywords.
let symbolKeywords: [String: [String]] = {
    let dir = URL(fileURLWithPath: "/System/Library/CoreServices/CoreGlyphs.bundle/Contents/Resources")
    func load(_ name: String) -> Any? {
        guard let data = try? Data(contentsOf: dir.appendingPathComponent(name)), data.count < 20_000_000 else { return nil }
        return try? PropertyListSerialization.propertyList(from: data, format: nil)
    }
    // Every symbol name (name_availability), plus extra keywords for those that have them (symbol_search).
    var index: [String: [String]] = [:]
    if let all = (load("name_availability.plist") as? [String: Any])?["symbols"] as? [String: Any] {
        for name in all.keys { index[name] = [] }
    }
    if let keywords = load("symbol_search.plist") as? [String: [String]] {
        for (name, words) in keywords { index[name] = words }
    }
    return index
}()

/// Find SF Symbols for some words, best first: a word in the symbol's own name beats a keyword match,
/// filled and simpler symbols (no badges, slashes or frames) are preferred.
func findSymbols(for words: [String], limit: Int = 10) -> [FolderDecoration] {
    // Style words in symbol names ("spoon.fill") say nothing about the subject.
    let styleWords: Set<String> = ["fill", "circle", "square", "rectangle", "slash", "badge", "and", "the", "left", "right",
                                   "up", "down", "front", "rear", "side", "top", "bottom", "with", "for", "symbol", "icon", "folder"]
    var seenWords = Set<String>()
    let wanted = words.map { stem($0.lowercased()) }
        .filter { $0.count >= 3 && !styleWords.contains($0) && seenWords.insert($0).inserted }
    guard !wanted.isEmpty else { return [] }
    let fussy = ["badge", "slash", "circle", "square", "rectangle", "app", "trianglebadge", "dashed", "hi", "ar", "he", "ja", "ko", "th", "zh", "rtl"]
    var scored: [(String, Int, String)] = []   // name, score, the word that matched best
    for (name, keywords) in symbolKeywords {
        let parts = name.split(separator: ".").map(String.init)
        guard parts.count <= 4 else { continue }   // long names are niche variants
        var score = 0, best = 0, bestWord = ""
        for (rank, word) in wanted.enumerated() {
            let weight = max(1, 6 - rank)   // earlier words matter more
            var gain = 0
            if parts.first.map({ stem($0) == word }) == true { gain = 10 * weight }
            else if parts.contains(where: { stem($0) == word }) { gain = 6 * weight }
            else if keywords.contains(where: { stem($0) == word }) { gain = 2 * weight }
            score += gain
            if gain > best { best = gain; bestWord = word }
        }
        guard score > 0 else { continue }
        if parts.last == "fill" { score += 3 }
        score -= parts.filter { fussy.contains($0) }.count * 6 + parts.count * 3
        scored.append((name, score, bestWord))
    }
    var seen = Set<String>(), perFamily: [String: Int] = [:], perWord: [String: Int] = [:]
    return scored.sorted { $0.1 != $1.1 ? $0.1 > $1.1 : $0.0 < $1.0 }
        .compactMap { pair -> FolderDecoration? in
            // Show one style per symbol (preferring filled), and at most two of a family (photo, photo.stack…).
            let base = pair.0.hasSuffix(".fill") ? String(pair.0.dropLast(5)) : pair.0
            let family = String(base.split(separator: ".").first ?? "")
            // Variety: at most two of a family (photo, photo.stack…) and two per matching word (document…).
            guard perFamily[family, default: 0] < 2, perWord[pair.2, default: 0] < 2,
                  seen.insert(base).inserted else { return nil }
            perFamily[family, default: 0] += 1
            perWord[pair.2, default: 0] += 1
            return FolderDecoration.bestSymbol(base)
        }
        .prefix(limit).map { $0 }
}

/// SF Symbols and emoji for a folder (or a typed search). Every symbol is checked against the
/// system and every emoji validated, so made-up names are dropped.
func suggestDecorations(for folder: URL?, searchedFor query: String?) async -> [FolderDecoration] {
    var symbols: [FolderDecoration] = [], emoji: [FolderDecoration] = []
    let subject = query.flatMap { cleanText($0, max: 100) } ?? folder.map { searchTerm(for: $0) } ?? ""
    // Words to look up in the SF Symbols index: the search itself first, then Apple Intelligence's.
    var words = subject.lowercased().split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map(String.init)
    for ch in subject { if let d = FolderDecoration(emoji: String(ch)) { emoji.append(d) } }
    #if canImport(FoundationModels)
    if #available(macOS 26.0, *), !subject.isEmpty {
        let model = SystemLanguageModel(guardrails: .permissiveContentTransformations)
        if case .available = model.availability {
            let session = LanguageModelSession(model: model, instructions: """
                You suggest icons for a folder on a Mac. Reply in exactly two lines:
                symbols: 10 Apple SF Symbols names that picture the subject, separated by commas (for example car.fill, fork.knife, house.fill)
                emoji: 6 emoji that picture the subject, separated by spaces
                The symbols line may use plain object words instead (for example car, fork, knife, house).
                """)
            let prompt = query != nil ? "Search: \(subject)" : "Folder name: \(subject)"
            if let reply = try? await session.respond(to: prompt) {
                if ProcessInfo.processInfo.environment["FIP_DEBUG"] != nil { print("raw:", reply.content) }
                for line in reply.content.split(separator: "\n") {
                    let lower = line.lowercased()
                    let body = line.split(separator: ":", maxSplits: 1).last.map(String.init) ?? ""
                    if lower.hasPrefix("symbols") {
                        for name in body.split(whereSeparator: { $0 == "," || $0 == " " }) {
                            let name = String(name).trimmingCharacters(in: .punctuationCharacters.subtracting(CharacterSet(charactersIn: ".")))
                            if let d = FolderDecoration.bestSymbol(name) { symbols.append(d) }   // a real symbol name
                            words += name.lowercased().split(separator: ".").map(String.init)      // and its words
                        }
                    }
                }
                // Emoji can turn up on any line (the model sometimes drops the "emoji:" label).
                for ch in reply.content { if let d = FolderDecoration(emoji: String(ch)) { emoji.append(d) } }
            }
        }
    }
    #endif
    // The Ideas words (everyday nouns like "fork", "dish") find symbols reliably too.
    if let folder { words += await suggestSearchTerms(for: folder, searchedFor: query).flatMap { $0.lowercased().split(separator: " ").map(String.init) } }
    // Index matches for the search words come first, then the model's own valid names.
    symbols = findSymbols(for: Array(subject.lowercased().split(separator: " ").map(String.init)), limit: 4)
        + symbols + findSymbols(for: words, limit: 12)
    if symbols.isEmpty && emoji.isEmpty {
        symbols = ["folder.fill", "star.fill", "heart.fill", "doc.fill", "photo.fill", "music.note", "house.fill", "briefcase.fill"]
            .compactMap { FolderDecoration(symbol: $0) }
    }
    var seen = Set<FolderDecoration>()
    return (symbols.prefix(10) + emoji.prefix(6)).filter { seen.insert($0).inserted }
}

func parseTerms(_ text: String) -> [String] {
    var seen = Set<String>()
    let allowed = CharacterSet.alphanumerics.union(.whitespaces).union(CharacterSet(charactersIn: "&'-"))
    return text
        .components(separatedBy: CharacterSet(charactersIn: ",\n;"))
        .map { term in
            String(term.unicodeScalars.filter { allowed.contains($0) })
                .trimmingCharacters(in: CharacterSet.whitespaces.union(.decimalDigits).union(CharacterSet(charactersIn: "-'")))
        }
        .filter { !$0.isEmpty && $0.count <= 30 && seen.insert($0.lowercased()).inserted }
        .prefix(6)
        .map { $0 }
}

// MARK: - API key (stored in your login Keychain)

enum APIKey {
    static let service = "FolderIconPicker"   // kept from the earlier name, so a saved key is still found
    static let account = "macosicons-api-key"

    /// Keys are plain printable ASCII; anything else (e.g. newlines) is rejected.
    static func isValid(_ key: String) -> Bool {
        (8...256).contains(key.count) && key.unicodeScalars.allSatisfy { $0.value > 32 && $0.value < 127 }
    }

    static func load() -> String? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: account,
                                    kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data, let key = String(data: data, encoding: .utf8), isValid(key)
        else { return nil }
        return key
    }

    @discardableResult
    static func save(_ key: String) -> Bool {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                   kSecAttrService as String: service,
                                   kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        guard !key.isEmpty else { return true }
        guard isValid(key) else { return false }
        var add = base
        add[kSecValueData as String] = Data(key.utf8)
        add[kSecAttrLabel as String] = "Set Folder Icon – macOSicons API key"
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }
}

// MARK: - Candidates

enum IconSource {
    case local(URL)
    case remote(icns: URL, thumbnail: URL?)
    case decoration(FolderDecoration)
    case customEmoji(CGImage)
}

final class Candidate {
    let name: String
    let detail: String
    let source: IconSource
    /// Extra lines for the tooltip (designer, style badges).
    var notes: [String] = []
    /// The designer's web page, if macOSicons has one (validated public https only).
    var designerURL: URL?
    var image: NSImage?
    var loading = false
    init(name: String, detail: String, source: IconSource) {
        self.name = name; self.detail = detail; self.source = source
    }
}

/// Search preferences, remembered between launches.
struct SearchSettings: Equatable {
    var smart = true            // semantic search: matches what icons look like, not just names
    var macOSOnly = true
    var liquidGlass = false
    var darkMode = false
    var officialOnly = false

    private static let defaults = UserDefaults.standard
    static func load() -> SearchSettings {
        var s = SearchSettings()
        if defaults.object(forKey: "smartSearch") != nil { s.smart = defaults.bool(forKey: "smartSearch") }
        if defaults.object(forKey: "macOSOnly") != nil { s.macOSOnly = defaults.bool(forKey: "macOSOnly") }
        s.liquidGlass = defaults.bool(forKey: "liquidGlassOnly")
        s.darkMode = defaults.bool(forKey: "darkModeOnly")
        s.officialOnly = defaults.bool(forKey: "officialOnly")
        return s
    }
    func save() {
        let d = Self.defaults
        d.set(smart, forKey: "smartSearch"); d.set(macOSOnly, forKey: "macOSOnly")
        d.set(liquidGlass, forKey: "liquidGlassOnly"); d.set(darkMode, forKey: "darkModeOnly")
        d.set(officialOnly, forKey: "officialOnly")
    }
    /// Filter strings for the API. Built only from these fixed rules, never from user text.
    var filters: [String] {
        var f: [String] = []
        if macOSOnly { f.append(#"platform = "macOS""#) }
        if liquidGlass { f.append("isLiquidGlass = true") }
        if darkMode { f.append("isDarkMode = true") }
        if officialOnly { f.append("isOfficial = true") }
        return f
    }
}

struct SearchResponse: Decodable {
    struct Hit: Decodable {
        let appName: String?
        let icnsUrl: String?
        let lowResPngUrl: String?
        let downloads: Int?
        let usersName: String?
        let credit: String?
        let designedBy: String?
        let designedByUrl: String?
        let isOfficial: Bool?
        let isLiquidGlass: Bool?
        let isDarkMode: Bool?
        let platform: String?
    }
    struct Semantic: Decodable {
        let applied: Bool?
        let reason: String?
    }
    let hits: [Hit]?
    let message: String?
    let semantic: Semantic?
}

/// Keep text from the API to one tidy line of limited length.
func cleanText(_ text: String?, max: Int) -> String? {
    guard let text else { return nil }
    let cleaned = String(text.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
        .map(Character.init)).trimmingCharacters(in: .whitespaces)
    return cleaned.isEmpty ? nil : String(cleaned.prefix(max))
}

// MARK: - Smart library search (all on this Mac)

/// Ask Apple Intelligence which icons in the library suit a search, judging by their names
/// (e.g. "car" → "BMW", "Folder Car Repair"). Only names that really exist are returned.
/// Names go in small batches, so one name tripping Apple's content filter can't block the rest.
func smartLibraryPicks(for query: String, folder: URL?, names: [String]) async -> Set<String> {
    #if canImport(FoundationModels)
    if #available(macOS 26.0, *) {
        let model = SystemLanguageModel(guardrails: .permissiveContentTransformations)
        guard case .available = model.availability,
              let query = cleanText(query, max: 100), !names.isEmpty else { return [] }
        let list = Array(names.prefix(400).map { String($0.prefix(60)) })
        let valid = Set(list)
        let batches = stride(from: 0, to: list.count, by: 30).map { Array(list[$0..<min($0 + 30, list.count)]) }
        var picked = Set<String>()
        for batch in batches {
            if Task.isCancelled { break }
            let session = LanguageModelSession(model: model, instructions: """
                You match a search to icon files by their names. Given a search and a list of icon names, \
                reply with the names from the list whose subject fits the search: synonyms, related things \
                and brands count (for "car": "BMW", "Folder Car Repair"; for "money": "Folder Coins"). \
                Reply with the names exactly as written in the list, separated by " | ", \
                or "none" if nothing fits. Never invent names.
                """)
            var prompt = "Search: \(query)\n"
            if let folder { prompt += "For a folder named: \(String(folder.lastPathComponent.prefix(100)))\n" }
            prompt += "Icon names:\n" + batch.joined(separator: "\n")
            guard let reply = try? await session.respond(to: prompt) else { continue }
            reply.content
                .split(whereSeparator: { $0 == "|" || $0 == "\n" })
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\"'-•*"))) }
                .filter { valid.contains($0) }   // ignore anything that isn't a real file name
                .forEach { picked.insert($0) }
        }
        return Set(picked.prefix(12))
    }
    #endif
    return []
}

/// Simple word stem so "books" finds "book" and "boxes" finds "box".
func stem(_ word: String) -> String {
    let w = word.lowercased()
    if w.count > 4, w.hasSuffix("es") { return String(w.dropLast(2)) }
    if w.count > 3, w.hasSuffix("s") { return String(w.dropLast()) }
    return w
}

func matches(_ text: String, _ word: String) -> Bool {
    let t = text.lowercased(), w = stem(word)
    return t.contains(w) || (w.count >= 4 && stem(t).hasPrefix(w))
}

/// Search the Mac Icons library. Exact: file names only. Smart: also what each icon looks like
/// (Vision labels) and related words (the Apple Intelligence ideas). Best matches first.
func localCandidates(matching query: String, smart: Bool = false, related: [String] = [],
                     picks: Set<String> = []) -> [Candidate] {
    let files = (try? FileManager.default.contentsOfDirectory(at: iconsDir, includingPropertiesForKeys: nil,
                                                              options: [.skipsHiddenFiles])) ?? []
    let words = query.lowercased().split(separator: " ").map(String.init)
    let relatedTerms = related.map { $0.lowercased() }.filter { !$0.isEmpty }
    var scored: [(Candidate, Int)] = []
    for url in files where imageExtensions.contains(url.pathExtension.lowercased()) {
        let name = url.deletingPathExtension().lastPathComponent
        var score = 0, detail = ""
        if words.allSatisfy({ matches(name, $0) }) {
            score = 100
        } else if smart {
            if picks.contains(name) {
                score = 60; detail = "Suggested by Apple Intelligence"
            } else if let term = relatedTerms.first(where: { term in term.split(separator: " ").allSatisfy { matches(name, String($0)) } }) {
                score = 40; detail = "Related: \(term)"
            }
        }
        guard score > 0 else { continue }
        scored.append((Candidate(name: name, detail: detail, source: .local(url)), score))
    }
    // Apple Intelligence's picks can be loose, so they're shown only when nothing else matches.
    if scored.contains(where: { $0.1 != 60 }) { scored.removeAll { $0.1 == 60 } }
    return scored
        .sorted { $0.1 != $1.1 ? $0.1 > $1.1 : $0.0.name.localizedStandardCompare($1.0.name) == .orderedAscending }
        .map(\.0)
}

/// macOSicons' per-second limit was hit; the caller waits briefly and retries.
struct RateLimited: Error {}
/// The monthly search allowance is used up; no point searching again this session.
struct QuotaExhausted: Error {}

/// How many macOSicons searches are left this month. Checking this doesn't use up a search.
struct SearchUsage {
    var used: Int, limit: Int, remaining: Int
    let resetsAt: Date?
    /// AI generation, counted per image.
    var generateRemaining: Int?, generateLimit: Int?
    var resetText: String {
        guard let resetsAt else { return "next month" }
        let f = DateFormatter(); f.setLocalizedDateFormatFromTemplate("d MMM")
        return f.string(from: resetsAt)
    }
}

func searchUsage(apiKey: String) async -> SearchUsage? {
    var request = URLRequest(url: usageEndpoint)
    request.setValue(apiKey, forHTTPHeaderField: "x-api-key")
    request.setValue("SetFolderIcon/2.0", forHTTPHeaderField: "User-Agent")
    guard let (data, status) = try? await fetch(request, maxBytes: 100_000), (200..<300).contains(status) else { return nil }
    struct Counts: Decodable { let used: Int?; let limit: Int?; let remaining: Int? }
    struct Endpoints: Decodable { let search: Counts?; let generate: Counts? }
    struct Period: Decodable { let resetsAt: String? }
    struct Response: Decodable { let endpoints: Endpoints?; let period: Period? }
    guard let r = try? JSONDecoder().decode(Response.self, from: data), let c = r.endpoints?.search,
          let limit = c.limit, limit >= 0, limit < 10_000_000 else { return nil }
    let used = max(0, c.used ?? 0)
    let remaining = max(0, c.remaining ?? (limit - used))
    let iso = ISO8601DateFormatter(); iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let resets = r.period?.resetsAt.flatMap { iso.date(from: $0) ?? ISO8601DateFormatter().date(from: $0) }
    let g = r.endpoints?.generate
    return SearchUsage(used: used, limit: limit, remaining: remaining, resetsAt: resets,
                       generateRemaining: g.flatMap { c in c.remaining ?? c.limit.map { $0 - (c.used ?? 0) } }.map { max(0, $0) },
                       generateLimit: g?.limit)
}

struct QuotaUsedUp: Error {}

/// Ask macOSicons' AI to generate folder icons. Returns the image addresses (public https only).
func generateFolderIcons(prompt: String, count: Int, apiKey: String) async throws -> [URL] {
    var request = URLRequest(url: generateEndpoint)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue(apiKey, forHTTPHeaderField: "x-api-key")
    request.setValue("SetFolderIcon/2.0", forHTTPHeaderField: "User-Agent")
    let body: [String: Any] = ["prompt": String(prompt.prefix(300)), "count": min(max(count, 1), 4),
                               "shape": "folder", "masked": true, "matting": true, "crop": true]
    request.httpBody = try JSONSerialization.data(withJSONObject: body)
    let (data, status) = try await fetch(request, maxBytes: 200_000, session: slowNetwork)
    guard (200..<300).contains(status) else {
        if status == 401 || status == 403 { throw AppError("macOSicons rejected the API key – update it in the settings menu.") }
        if status == 402 || status == 429 { throw QuotaUsedUp() }
        throw AppError("macOSicons couldn’t generate icons (HTTP \(status)).")   // don't echo server text
    }
    struct Image: Decodable { let imageUrl: String? }
    struct Response: Decodable { let ok: Bool?; let images: [Image]? }
    let r = try? JSONDecoder().decode(Response.self, from: data)
    let urls = (r?.images ?? []).prefix(4).compactMap { $0.imageUrl.flatMap(URL.init(string:)) }.filter(isSafeRemoteURL)
    guard !urls.isEmpty else { throw AppError("macOSicons didn’t return any icons.") }
    return urls
}

struct RemoteResults {
    let candidates: [Candidate]
    let total: Int?
    /// Set when smart search was asked for but the server fell back to name matching.
    let smartFellBack: Bool
}

func remoteCandidates(matching query: String, apiKey: String, settings: SearchSettings) async throws -> RemoteResults {
    var request = URLRequest(url: searchEndpoint)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue(apiKey, forHTTPHeaderField: "x-api-key")
    request.setValue("SetFolderIcon/2.0", forHTTPHeaderField: "User-Agent")
    var options: [String: Any] = ["hitsPerPage": 50, "page": 1, "filters": settings.filters]
    if settings.smart { options["mode"] = "semantic" }
    let body: [String: Any] = ["query": String(query.prefix(100)), "searchOptions": options]
    request.httpBody = try JSONSerialization.data(withJSONObject: body)

    let (data, status) = try await fetch(request, maxBytes: Limits.apiResponseBytes)
    struct Totals: Decodable { let totalHits: Int? }
    let decoded = try? JSONDecoder().decode(SearchResponse.self, from: data)
    let total = (try? JSONDecoder().decode(Totals.self, from: data))?.totalHits
    guard (200..<300).contains(status) else {
        if status == 401 || status == 403 { throw AppError("macOSicons rejected the API key – click “API Key” to update it.") }
        if status == 429 {
            struct Limit: Decodable { let message: String?; let statusMessage: String? }
            let info = try? JSONDecoder().decode(Limit.self, from: data)
            let text = [info?.message, info?.statusMessage].compactMap { cleanText($0, max: 140) }.joined(separator: " ")
            if text.lowercased().contains("second") { throw RateLimited() }
            throw QuotaExhausted()   // monthly allowance used up
        }
        throw AppError("macOSicons search failed (HTTP \(status)).")   // don't echo server text
    }
    let candidates: [Candidate] = (decoded?.hits ?? []).prefix(100).compactMap { hit in
        guard let name = cleanText(hit.appName, max: 60), let icns = hit.icnsUrl.flatMap(URL.init(string:)),
              isSafeRemoteURL(icns) else { return nil }
        let designer = cleanText(hit.designedBy, max: 40) ?? cleanText(hit.credit, max: 40) ?? cleanText(hit.usersName, max: 40)
        var parts: [String] = []
        if hit.isOfficial == true { parts.append("Official") } else if let designer { parts.append(designer) }
        if let d = hit.downloads { parts.append("↓ \(d)") }
        let thumb = hit.lowResPngUrl.flatMap(URL.init(string:)).flatMap { isSafeRemoteURL($0) ? $0 : nil }
        let candidate = Candidate(name: name, detail: parts.joined(separator: "  ·  "), source: .remote(icns: icns, thumbnail: thumb))
        if let designer { candidate.notes.append(hit.isOfficial == true ? "Official icon by \(designer)" : "Designed by \(designer)") }
        var style: [String] = []
        if hit.isLiquidGlass == true { style.append("Liquid Glass") }
        if hit.isDarkMode == true { style.append("Dark mode") }
        if let platform = cleanText(hit.platform, max: 10) { style.append(platform) }
        if !style.isEmpty { candidate.notes.append(style.joined(separator: " · ")) }
        candidate.designerURL = hit.designedByUrl.flatMap(URL.init(string:)).flatMap { isSafeRemoteURL($0) ? $0 : nil }
        return candidate
    }
    let fellBack = settings.smart && decoded?.semantic?.applied == false
    return RemoteResults(candidates: candidates, total: total, smartFellBack: fellBack)
}

// MARK: - Styling helpers

func symbol(_ name: String, size: CGFloat = 13, weight: NSFont.Weight = .regular) -> NSImage? {
    NSImage(systemSymbolName: name, accessibilityDescription: nil)?
        .withSymbolConfiguration(.init(pointSize: size, weight: weight))
}

func button(_ title: String, symbolName: String, target: AnyObject, action: Selector) -> NSButton {
    let b = NSButton(title: title, image: symbol(symbolName) ?? NSImage(), target: target, action: action)
    b.imagePosition = .imageLeading
    b.bezelStyle = .push
    b.controlSize = .large
    glassify(b)
    return b
}

/// Liquid Glass buttons on macOS 26 and later (optionally tinted); the standard look before that.
func glassify(_ button: NSButton, tint: NSColor? = nil) {
    if #available(macOS 26.0, *) {
        button.bezelStyle = .glass
        if let tint { button.bezelColor = tint }
    }
}

/// Wrap a view in a glass capsule on macOS 26 and later; a plain padded wrapper before that.
func glassCapsule(_ content: NSView, clear: Bool = false, padX: CGFloat = 8, padY: CGFloat = 3) -> NSView {
    content.translatesAutoresizingMaskIntoConstraints = false
    let inner = NSView()
    inner.addSubview(content)
    NSLayoutConstraint.activate([
        content.leadingAnchor.constraint(equalTo: inner.leadingAnchor, constant: padX),
        content.trailingAnchor.constraint(equalTo: inner.trailingAnchor, constant: -padX),
        content.topAnchor.constraint(equalTo: inner.topAnchor, constant: padY),
        content.bottomAnchor.constraint(equalTo: inner.bottomAnchor, constant: -padY),
    ])
    if #available(macOS 26.0, *) {
        let glass = NSGlassEffectView()
        glass.style = clear ? .clear : .regular
        glass.cornerRadius = 15
        glass.contentView = inner
        return glass
    }
    return inner
}

/// A rounded tile that highlights on hover and shows selection with an accent ring.
final class TileView: NSView {
    var isHovered = false { didSet { needsDisplay = true } }
    var isSelected = false { didSet { needsDisplay = true } }
    private var tracking: NSTrackingArea?

    override init(frame: NSRect) {
        super.init(frame: frame)
        wantsLayer = true
        layer?.cornerRadius = 14
        layer?.cornerCurve = .continuous
    }
    required init?(coder: NSCoder) { fatalError() }

    override var wantsUpdateLayer: Bool { true }
    override func updateLayer() {
        let bg: NSColor = isSelected ? .controlAccentColor.withAlphaComponent(0.18)
            : isHovered ? .labelColor.withAlphaComponent(0.06) : .clear
        layer?.backgroundColor = bg.cgColor
        layer?.borderWidth = isSelected ? 2 : 0
        layer?.borderColor = NSColor.controlAccentColor.cgColor
    }
    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let tracking { removeTrackingArea(tracking) }
        let area = NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
                                  owner: self, userInfo: nil)
        addTrackingArea(area)
        tracking = area
    }
    override func mouseEntered(with event: NSEvent) { isHovered = true }
    override func mouseExited(with event: NSEvent) { isHovered = false }
}

/// A coloured capsule button with its icon and text centred together.
/// Toggle pills are filled with their colour when on and softly tinted when off;
/// momentary pills (search ideas) are always softly tinted and darken on hover.
final class Pill: NSControl {
    enum Kind { case toggle, momentary, segment }
    let kind: Kind
    let tint: NSColor
    var title: String { didSet { label.stringValue = title; setAccessibilityLabel(title); invalidateIntrinsicContentSize() } }
    var isOn: Bool { didSet { refresh() } }
    private var isHovered = false { didSet { refresh() } }
    private var isPressed = false { didSet { refresh() } }
    private let iconView = NSImageView()
    private let label = NSTextField(labelWithString: "")
    private var tracking: NSTrackingArea?
    /// On macOS 26+, momentary pills sit on tinted Liquid Glass (an NSGlassEffectView).
    private var glass: NSView?

    private let height: CGFloat

    init(_ title: String, symbolName: String?, tint: NSColor, kind: Kind = .toggle, isOn: Bool = false,
         height: CGFloat = 26, target: AnyObject?, action: Selector?) {
        self.title = title; self.tint = tint; self.kind = kind; self.isOn = isOn; self.height = height
        super.init(frame: .zero)
        self.target = target
        self.action = action
        wantsLayer = true
        layer?.cornerCurve = .continuous
        layer?.cornerRadius = height / 2
        label.stringValue = title
        label.font = .systemFont(ofSize: 12, weight: .semibold)
        label.alignment = .center
        var views: [NSView] = [label]
        if let symbolName, let image = symbol(symbolName, size: 11, weight: .semibold) {
            iconView.image = image
            iconView.imageScaling = .scaleNone
            iconView.setContentHuggingPriority(.required, for: .horizontal)
            views.insert(iconView, at: 0)
        }
        let stack = NSStackView(views: views)
        stack.orientation = .horizontal
        stack.alignment = .centerY
        stack.spacing = 5
        stack.translatesAutoresizingMaskIntoConstraints = false
        if kind == .momentary, #available(macOS 26.0, *) {
            let g = NSGlassEffectView()
            g.cornerRadius = height / 2
            let content = NSView()
            g.contentView = content
            g.translatesAutoresizingMaskIntoConstraints = false
            addSubview(g)
            NSLayoutConstraint.activate([
                g.leadingAnchor.constraint(equalTo: leadingAnchor), g.trailingAnchor.constraint(equalTo: trailingAnchor),
                g.topAnchor.constraint(equalTo: topAnchor), g.bottomAnchor.constraint(equalTo: bottomAnchor),
            ])
            content.addSubview(stack)
            glass = g
        } else {
            addSubview(stack)
        }
        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            heightAnchor.constraint(equalToConstant: height),
        ])
        setAccessibilityElement(true)
        setAccessibilityRole(kind == .toggle ? .checkBox : kind == .segment ? .radioButton : .button)
        setAccessibilityLabel(title)
        refresh()
    }
    required init?(coder: NSCoder) { fatalError() }

    override var intrinsicContentSize: NSSize {
        let iconWidth: CGFloat = iconView.image == nil ? 0 : (iconView.image!.size.width + 5)
        return NSSize(width: ceil(label.intrinsicContentSize.width + iconWidth + 24), height: height)
    }

    /// Colour scheme: neutral when off (only the icon is coloured), a soft wash of the
    /// pill's colour with a matching outline when on, and readable label-coloured text.
    func refresh() {
        let neutral = NSColor.labelColor
        var background: NSColor, border: NSColor, text: NSColor, icon: NSColor
        switch kind {
        case .toggle where isOn:
            background = tint.withAlphaComponent(isPressed ? 0.38 : isHovered ? 0.30 : 0.24)
            border = tint.withAlphaComponent(0.8)
            text = .labelColor
            icon = tint
        case .toggle:
            background = neutral.withAlphaComponent(isPressed ? 0.16 : isHovered ? 0.10 : 0.05)
            border = neutral.withAlphaComponent(0.12)
            text = .secondaryLabelColor
            icon = tint.withAlphaComponent(0.85)
        case .momentary:
            background = tint.withAlphaComponent(isPressed ? 0.36 : isHovered ? 0.26 : 0.16)
            border = tint.withAlphaComponent(0.35)
            text = .labelColor
            icon = tint
        case .segment:
            background = isOn ? .clear : neutral.withAlphaComponent(isHovered ? 0.06 : 0)   // the track slides a highlight here
            border = .clear
            text = isOn ? .labelColor : .secondaryLabelColor
            icon = isOn ? tint : .secondaryLabelColor
        }
        if #available(macOS 26.0, *), let glass = glass as? NSGlassEffectView {
            // Tinted glass instead of a flat fill; hover and press deepen the tint.
            glass.tintColor = tint.withAlphaComponent(isPressed ? 0.5 : isHovered ? 0.38 : 0.26)
            background = .clear
            border = .clear
            text = .labelColor
        }
        label.textColor = text
        iconView.contentTintColor = icon
        // Resolve dynamic colours for the current light/dark appearance.
        effectiveAppearance.performAsCurrentDrawingAppearance {
            layer?.backgroundColor = background.cgColor
            layer?.borderColor = border.cgColor
        }
        layer?.borderWidth = border == .clear ? 0 : 1
        setAccessibilityValue(kind == .momentary ? nil : (isOn ? 1 : 0))
    }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        refresh()   // re-resolve dynamic colours for light/dark mode
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let tracking { removeTrackingArea(tracking) }
        let area = NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
                                  owner: self, userInfo: nil)
        addTrackingArea(area)
        tracking = area
    }
    override func mouseEntered(with event: NSEvent) { isHovered = true }
    override func mouseExited(with event: NSEvent) { isHovered = false }
    override func mouseDown(with event: NSEvent) { isPressed = true }
    override func mouseUp(with event: NSEvent) {
        isPressed = false
        guard bounds.contains(convert(event.locationInWindow, from: nil)) else { return }
        if kind == .toggle { isOn.toggle() }
        sendAction(action, to: target)
    }
    override func accessibilityPerformPress() -> Bool {
        if kind == .toggle { isOn.toggle() }
        sendAction(action, to: target)
        return true
    }
}

/// A Finder tag you can switch on or off: a colour dot and the tag's name. Right-click to set its colour.
final class TagChip: NSControl {
    let name: String
    var colour: FolderColour { didSet { needsDisplay = true } }
    var isOn = false { didSet { needsDisplay = true; label.textColor = isOn ? .labelColor : .secondaryLabelColor; setAccessibilityValue(isOn ? 1 : 0) } }
    private var hovered = false { didSet { needsDisplay = true } }
    private let label = NSTextField(labelWithString: "")

    init(_ name: String, colour: FolderColour, target: AnyObject, action: Selector) {
        self.name = name; self.colour = colour
        super.init(frame: .zero)
        self.target = target; self.action = action
        translatesAutoresizingMaskIntoConstraints = false
        label.stringValue = name
        label.font = .systemFont(ofSize: 12, weight: .semibold)
        label.textColor = .secondaryLabelColor
        label.translatesAutoresizingMaskIntoConstraints = false
        addSubview(label)
        NSLayoutConstraint.activate([
            heightAnchor.constraint(equalToConstant: 24),
            label.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 24),
            label.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -10),
            label.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
        toolTip = "Click to add or remove the \(name) tag. Right-click to set its colour."
        setAccessibilityElement(true)
        setAccessibilityRole(.checkBox)
        setAccessibilityLabel("\(name) tag")
        addTrackingArea(NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self))
    }
    required init?(coder: NSCoder) { fatalError() }

    override func draw(_ dirtyRect: NSRect) {
        let capsule = NSBezierPath(roundedRect: bounds.insetBy(dx: 0.5, dy: 0.5), xRadius: bounds.height / 2 - 0.5, yRadius: bounds.height / 2 - 0.5)
        if isOn {
            (colour == .none ? NSColor.labelColor.withAlphaComponent(0.16) : colour.color.withAlphaComponent(0.32)).setFill()
            capsule.fill()
        } else {
            NSColor.labelColor.withAlphaComponent(hovered ? 0.08 : 0.03).setFill()
            capsule.fill()
            NSColor.labelColor.withAlphaComponent(0.14).setStroke()
            capsule.lineWidth = 1
            capsule.stroke()
        }
        let dot = NSRect(x: 9, y: bounds.midY - 5, width: 10, height: 10)
        if colour == .none {
            NSColor.secondaryLabelColor.setStroke()
            let ring = NSBezierPath(ovalIn: dot.insetBy(dx: 0.75, dy: 0.75)); ring.lineWidth = 1.5; ring.stroke()
        } else {
            colour.color.setFill(); NSBezierPath(ovalIn: dot).fill()
        }
    }
    override func mouseEntered(with event: NSEvent) { hovered = true }
    override func mouseExited(with event: NSEvent) { hovered = false }
    override func mouseDown(with event: NSEvent) {}
    override func mouseUp(with event: NSEvent) {
        guard bounds.contains(convert(event.locationInWindow, from: nil)) else { return }
        sendAction(action, to: target)
    }
    override func accessibilityPerformPress() -> Bool { sendAction(action, to: target); return true }
}

/// A small coloured circle for menus.
func colourSwatch(_ colour: FolderColour) -> NSImage {
    NSImage(size: NSSize(width: 12, height: 12), flipped: false) { rect in
        if colour == .none {
            NSColor.secondaryLabelColor.setStroke()
            let ring = NSBezierPath(ovalIn: rect.insetBy(dx: 1.5, dy: 1.5)); ring.lineWidth = 1.5; ring.stroke()
        } else {
            colour.color.setFill(); NSBezierPath(ovalIn: rect.insetBy(dx: 1, dy: 1)).fill()
        }
        return true
    }
}

/// Fixed-width label at the start of an options row, so the rows line up.
func rowLabel(_ text: String, symbolName: String, tint: NSColor) -> NSView {
    let icon = NSImageView(image: symbol(symbolName, size: 12, weight: .semibold) ?? NSImage())
    icon.contentTintColor = tint
    let label = NSTextField(labelWithString: text)
    label.font = .systemFont(ofSize: 12, weight: .semibold)
    label.textColor = .secondaryLabelColor
    let stack = NSStackView(views: [icon, label])
    stack.spacing = 5
    stack.alignment = .centerY
    stack.translatesAutoresizingMaskIntoConstraints = false
    stack.widthAnchor.constraint(equalToConstant: 72).isActive = true
    return stack
}

/// Rounded neutral track holding segment pills, like a native segmented control.
final class SegmentTrack: NSView {
    let pills: [Pill]
    private let indicator = NSView()
    private let isGlass: Bool
    private var animating = false

    init(_ pills: [Pill]) {
        self.pills = pills
        if #available(macOS 26.0, *) { isGlass = true } else { isGlass = false }
        super.init(frame: .zero)
        let stack = NSStackView(views: pills)
        stack.spacing = 2
        stack.translatesAutoresizingMaskIntoConstraints = false
        indicator.wantsLayer = true
        indicator.layer?.cornerCurve = .continuous
        let content = NSView()
        content.addSubview(indicator)
        content.addSubview(stack)
        var host: NSView = content
        if #available(macOS 26.0, *) {
            let glass = NSGlassEffectView()
            glass.cornerRadius = 13
            glass.contentView = content
            host = glass
        } else {
            wantsLayer = true
            layer?.cornerCurve = .continuous
            layer?.cornerRadius = 13
        }
        host.translatesAutoresizingMaskIntoConstraints = false
        addSubview(host)
        NSLayoutConstraint.activate([
            host.leadingAnchor.constraint(equalTo: leadingAnchor),
            host.trailingAnchor.constraint(equalTo: trailingAnchor),
            host.topAnchor.constraint(equalTo: topAnchor),
            host.bottomAnchor.constraint(equalTo: bottomAnchor),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 2),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -2),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor),
            heightAnchor.constraint(equalToConstant: 26),
        ])
        colourIndicator()
    }
    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        if !animating { moveIndicator(animated: false) }
    }

    /// Slide the highlight to the selected segment.
    func moveIndicator(animated: Bool) {
        guard let on = pills.first(where: { $0.isOn }), let parent = indicator.superview else {
            indicator.isHidden = true; return
        }
        let target = on.convert(on.bounds, to: parent)
        indicator.isHidden = false
        indicator.layer?.cornerRadius = target.height / 2
        guard animated, window != nil, !indicator.frame.isEmpty else { indicator.frame = target; return }
        animating = true
        NSAnimationContext.runAnimationGroup({ ctx in
            ctx.duration = 0.28
            ctx.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
            ctx.allowsImplicitAnimation = true
            indicator.animator().frame = target
        }, completionHandler: { [weak self] in self?.animating = false })
    }

    private func colourIndicator() {
        effectiveAppearance.performAsCurrentDrawingAppearance {
            indicator.layer?.backgroundColor = NSColor.labelColor.withAlphaComponent(isGlass ? 0.14 : 0.16).cgColor
            if !isGlass {
                layer?.backgroundColor = NSColor.labelColor.withAlphaComponent(0.05).cgColor
                layer?.borderColor = NSColor.labelColor.withAlphaComponent(0.12).cgColor
                layer?.borderWidth = 1
            }
        }
    }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        colourIndicator()
    }
}

/// Tag-colour dots, like the ones Finder shows by a tagged item's name (up to three, overlapping).
final class TagBadge: NSView {
    var colours: [FolderColour] = [] { didSet { isHidden = colours.isEmpty; needsDisplay = true } }
    override init(frame: NSRect) { super.init(frame: frame); isHidden = true }
    required init?(coder: NSCoder) { fatalError() }
    override func draw(_ dirtyRect: NSRect) {
        let d = bounds.height
        for (i, colour) in colours.suffix(3).reversed().enumerated() {
            let rect = NSRect(x: bounds.maxX - d - CGFloat(i) * (d * 0.55), y: 0, width: d, height: d)
            NSColor.windowBackgroundColor.setFill(); NSBezierPath(ovalIn: rect).fill()
            colour.color.setFill(); NSBezierPath(ovalIn: rect.insetBy(dx: 2, dy: 2)).fill()
        }
    }
}

/// A small meter for one monthly allowance: a label, a bar of what's left, and "left/limit".
/// Green while more than half is left, orange below half, red below a fifth.
final class UsageBar: NSView {
    let title: String
    var remaining = 0 { didSet { needsDisplay = true } }
    var limit = 0 { didSet { needsDisplay = true } }
    private let barWidth: CGFloat = 64
    init(_ title: String) { self.title = title; super.init(frame: .zero); setAccessibilityElement(true); setAccessibilityRole(.levelIndicator) }
    required init?(coder: NSCoder) { fatalError() }

    var fraction: CGFloat { limit > 0 ? CGFloat(min(max(remaining, 0), limit)) / CGFloat(limit) : 0 }
    var colour: NSColor { fraction > 0.5 ? .systemGreen : fraction > 0.2 ? .systemOrange : .systemRed }
    private var attrs: [NSAttributedString.Key: Any] { [.font: NSFont.systemFont(ofSize: 11, weight: .medium), .foregroundColor: NSColor.secondaryLabelColor] }
    private var countText: String { "\(remaining)/\(limit)" }
    override var intrinsicContentSize: NSSize {
        let t = (title as NSString).size(withAttributes: attrs).width
        let c = ("000/000" as NSString).size(withAttributes: attrs).width   // fixed width, so it doesn't jiggle
        return NSSize(width: ceil(t + 6 + barWidth + 6 + c), height: 16)
    }
    override func draw(_ dirtyRect: NSRect) {
        let titleSize = (title as NSString).size(withAttributes: attrs)
        (title as NSString).draw(at: NSPoint(x: 0, y: (bounds.height - titleSize.height) / 2), withAttributes: attrs)
        let track = NSRect(x: ceil(titleSize.width) + 6, y: bounds.midY - 3, width: barWidth, height: 6)
        NSColor.labelColor.withAlphaComponent(0.12).setFill()
        NSBezierPath(roundedRect: track, xRadius: 3, yRadius: 3).fill()
        if fraction > 0 {
            var fill = track; fill.size.width = max(6, track.width * fraction)
            colour.setFill()
            NSBezierPath(roundedRect: fill, xRadius: 3, yRadius: 3).fill()
        }
        var countAttrs = attrs
        countAttrs[.foregroundColor] = fraction <= 0.2 ? colour : NSColor.secondaryLabelColor
        countAttrs[.font] = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .medium)
        let cs = (countText as NSString).size(withAttributes: countAttrs)
        (countText as NSString).draw(at: NSPoint(x: track.maxX + 6, y: (bounds.height - cs.height) / 2), withAttributes: countAttrs)
        setAccessibilityLabel("\(title): \(remaining) of \(limit) left")
    }
}

/// Thin vertical divider between groups of pills.
func pillDivider() -> NSView {
    let box = NSBox()
    box.boxType = .separator
    box.translatesAutoresizingMaskIntoConstraints = false
    box.heightAnchor.constraint(equalToConstant: 16).isActive = true
    return box
}

/// Collection view that asks its owner for a right-click menu for the clicked icon.
final class IconCollectionView: NSCollectionView {
    var menuProvider: ((IndexPath) -> NSMenu?)?
    override func menu(for event: NSEvent) -> NSMenu? {
        let point = convert(event.locationInWindow, from: nil)
        guard let path = indexPathForItem(at: point) else { return nil }
        return menuProvider?(path)
    }
}

// MARK: - Grid item & section header

final class IconItem: NSCollectionViewItem {
    static let id = NSUserInterfaceItemIdentifier("IconItem")
    let tile = TileView()
    let iconView = NSImageView()
    let titleLabel = NSTextField(labelWithString: "")
    let detailLabel = NSTextField(labelWithString: "")

    override func loadView() {
        iconView.imageScaling = .scaleProportionallyUpOrDown
        iconView.wantsLayer = true
        let shadow = NSShadow()
        shadow.shadowBlurRadius = 6
        shadow.shadowOffset = NSSize(width: 0, height: -2)
        shadow.shadowColor = NSColor.black.withAlphaComponent(0.25)
        iconView.shadow = shadow
        for label in [titleLabel, detailLabel] {
            label.alignment = .center
            label.lineBreakMode = .byTruncatingTail
            label.maximumNumberOfLines = 1
        }
        titleLabel.font = .systemFont(ofSize: 12, weight: .medium)
        detailLabel.font = .systemFont(ofSize: 10)
        detailLabel.textColor = .secondaryLabelColor
        for sub in [iconView, titleLabel, detailLabel] as [NSView] {
            sub.translatesAutoresizingMaskIntoConstraints = false
            tile.addSubview(sub)
        }
        NSLayoutConstraint.activate([
            iconView.topAnchor.constraint(equalTo: tile.topAnchor, constant: 12),
            iconView.centerXAnchor.constraint(equalTo: tile.centerXAnchor),
            iconView.widthAnchor.constraint(equalToConstant: 84),
            iconView.heightAnchor.constraint(equalToConstant: 84),
            titleLabel.topAnchor.constraint(equalTo: iconView.bottomAnchor, constant: 8),
            titleLabel.leadingAnchor.constraint(equalTo: tile.leadingAnchor, constant: 6),
            titleLabel.trailingAnchor.constraint(equalTo: tile.trailingAnchor, constant: -6),
            detailLabel.topAnchor.constraint(equalTo: titleLabel.bottomAnchor, constant: 2),
            detailLabel.leadingAnchor.constraint(equalTo: tile.leadingAnchor, constant: 6),
            detailLabel.trailingAnchor.constraint(equalTo: tile.trailingAnchor, constant: -6),
        ])
        view = tile
    }

    func setImage(_ image: NSImage?, animated: Bool) {
        if let image {
            iconView.image = image
            iconView.contentTintColor = nil
            if animated {
                iconView.alphaValue = 0
                NSAnimationContext.runAnimationGroup { ctx in
                    ctx.duration = 0.25
                    iconView.animator().alphaValue = 1
                }
            }
        } else {
            iconView.image = symbol("photo", size: 34, weight: .light)
            iconView.contentTintColor = .quaternaryLabelColor
        }
    }

    override var isSelected: Bool { didSet { tile.isSelected = isSelected } }
    override func prepareForReuse() {
        super.prepareForReuse()
        tile.isHovered = false
        iconView.alphaValue = 1
    }
}

final class SectionHeader: NSView, NSCollectionViewElement {
    static let id = NSUserInterfaceItemIdentifier("SectionHeader")
    let iconView = NSImageView()
    let label = NSTextField(labelWithString: "")
    let countLabel = NSTextField(labelWithString: "")

    override init(frame: NSRect) {
        super.init(frame: frame)
        label.font = .systemFont(ofSize: 13, weight: .semibold)
        countLabel.font = .systemFont(ofSize: 12)
        countLabel.textColor = .tertiaryLabelColor
        iconView.contentTintColor = .secondaryLabelColor
        let stack = NSStackView(views: [iconView, label, countLabel])
        stack.spacing = 6
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 18),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -4),
        ])
    }
    required init?(coder: NSCoder) { fatalError() }
}

// MARK: - About

@MainActor
func showAboutPanel() {
    let body = NSMutableAttributedString()
    let para = NSMutableParagraphStyle()
    para.alignment = .center
    para.paragraphSpacing = 6
    let text: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: 11), .foregroundColor: NSColor.labelColor,
                                               .paragraphStyle: para]
    func add(_ string: String, link: String? = nil) {
        var attrs = text
        if let link, let url = URL(string: link) { attrs[.link] = url }
        body.append(NSAttributedString(string: string, attributes: attrs))
    }
    add("Icon search powered by ")
    add("macOSicons.com", link: "https://macosicons.com")
    add("\n\n")
    add("GitHub", link: "https://github.com/steve-hodgkiss/set-folder-icon")
    add("  ·  MIT licence")
    NSApp.activate(ignoringOtherApps: true)
    // An empty build version stops the panel repeating the version in brackets.
    NSApp.orderFrontStandardAboutPanel(options: [.credits: body, .version: ""])
}

// MARK: - Picker window

@MainActor
final class PickerController: NSObject, NSWindowDelegate, NSCollectionViewDataSource,
                              NSCollectionViewDelegate, NSCollectionViewDelegateFlowLayout, NSSearchFieldDelegate {
    let folders: [URL]
    let window: NSWindow
    let searchField = NSSearchField()
    let collectionView = IconCollectionView()
    let statusLabel = NSTextField(labelWithString: "")
    let spinner = NSProgressIndicator()
    let emptyLabel = NSTextField(labelWithString: "")
    let suggestionRow = NSStackView()
    var smartPill: Pill!
    var exactPill: Pill!
    var settings = SearchSettings.load()
    var lastRemoteSearch = Date.distantPast
    /// Results already fetched this session, so repeating a search costs nothing.
    var remoteCache: [String: RemoteResults] = [:]
    /// Set once macOSicons says the monthly allowance is used up.
    var quotaExhausted = false
    /// Searches left this month, checked once per window (the check itself is free).
    var usage: SearchUsage? { didSet { updateUsageMeter() } }
    let searchesBar = UsageBar("Searches")
    let generationsBar = UsageBar("AI icons")
    var usageMeter: NSStackView!
    var usageChecked = false
    var quotaMessage: String { "No searches left – they reset on \(usage?.resetText ?? "the 1st")" }
    /// The Apple Intelligence ideas currently showing, and what they were made for.
    var ideasTask: Task<Void, Never>?
    var ideasGeneration = 0
    var ideasQuery: String?
    /// The current ideas, also used as related words for Smart library search.
    var ideaTerms: [String] = []
    /// Library icons Apple Intelligence picked for the current search, and that search.
    var libraryPicks: Set<String> = []
    var libraryPicksQuery: String?
    var picksTask: Task<Void, Never>?

    /// Shorter searches are matched against your library only.
    static let minimumOnlineQueryLength = 3
    var applyButton: NSButton!
    var library: [Candidate] = []
    /// SF Symbols and emoji for the folder or search (middle section), and the colour to give the folder.
    var decorations: [Candidate] = []
    /// Custom emoji made in this window, newest first. They stay at the front of the section.
    var madeEmoji: [Candidate] = []
    var decorationsQuery: String??
    var decorationsTask: Task<Void, Never>?
    /// Your Finder tags. Only the ones you switch on or off change; the folders' other tags stay.
    var tagChips: [TagChip] = []
    var tagsAdded = Set<String>(), tagsRemoved = Set<String>()
    var tagsTouched: Bool { !tagsAdded.isEmpty || !tagsRemoved.isEmpty }
    /// The colour symbol and emoji folders take: the last selected tag that has a colour.
    var colour: FolderColour { tagChips.last { $0.isOn && $0.colour != .none }?.colour ?? .none }
    /// Tabs: 0 Library, 1 Symbols & Emoji, 2 macOSicons. The grid shows only the current tab's list.
    var currentTab = min(max(UserDefaults.standard.integer(forKey: "lastTab"), 0), 2)
    var tabPills: [Pill] = []
    let optionsRow = NSStackView()
    var modeTrack: SegmentTrack!
    var tabTrack: SegmentTrack!
    /// Header button that shows the selected tags and opens the tag list.
    var tagsButton: NSButton!
    let tagPopover = NSPopover()
    var filtersButton: Pill!
    var generateButton: Pill!
    var emojiButton: Pill!
    var emojiMaker: AnyObject?
    /// Library tab: Smart/Exact lives in this menu (on the macOSicons tab it's in Filters).
    var searchModeButton: Pill!
    var generating = false
    var firstSearch = true
    /// The folder icon in the header, which previews the selected icon.
    let folderIcon = NSImageView()
    let tagBadge = TagBadge()
    var originalFolderIcon: NSImage?
    var remote: [Candidate] = []
    var generation = 0
    var searchTask: Task<Void, Never>?
    /// The API key, read from the Keychain once per launch and off the main thread
    /// (macOS may show a Keychain permission prompt, which must not freeze the window).
    var cachedKey: String??
    /// One shared Keychain read, so several quick searches can't queue up several prompts.
    var keyTask: Task<String?, Never>?

    func apiKey() async -> String? {
        if let cachedKey { return cachedKey }
        if keyTask == nil { keyTask = Task.detached { APIKey.load() } }
        let key = await keyTask!.value
        cachedKey = .some(key)
        return key
    }

    static let sectionTitles = ["Your Library", "Symbols & Emoji", "macOSicons"]
    static let sectionSymbols = ["icloud", "face.smiling", "globe"]
    static let remoteSection = 2

    init(folders: [URL]) {
        self.folders = folders
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 840, height: 680),
                          styleMask: [.titled, .closable, .resizable, .miniaturizable, .fullSizeContentView],
                          backing: .buffered, defer: false)
        super.init()
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.title = "Set Folder Icon"
        window.minSize = NSSize(width: 600, height: 440)
        window.delegate = self
        window.isReleasedWhenClosed = false
        buildUI()
        searchField.stringValue = folders.first.map(searchTerm(for:)) ?? ""
        runSearch(immediately: true)
        loadSuggestions()
        loadDecorations(for: nil)
    }

    func list(_ tab: Int) -> [Candidate] { [library, decorations, remote][tab] }
    func candidates(in section: Int) -> [Candidate] { section == currentTab ? list(section) : [] }

    // MARK: Layout

    func buildUI() {
        let root = NSVisualEffectView()
        root.material = .underWindowBackground
        root.blendingMode = .behindWindow
        root.state = .followsWindowActiveState
        window.contentView = root

        // Header: folder icon + title
        originalFolderIcon = folders.first.map { NSWorkspace.shared.icon(forFile: $0.path) } ?? NSWorkspace.shared.icon(for: .folder)
        folderIcon.image = originalFolderIcon
        folderIcon.imageScaling = .scaleProportionallyUpOrDown
        folderIcon.toolTip = "Preview of the selected icon"
        tagBadge.translatesAutoresizingMaskIntoConstraints = false
        folderIcon.addSubview(tagBadge)
        let title = NSTextField(labelWithString: "Choose an icon")
        title.font = .systemFont(ofSize: 22, weight: .bold)
        let target = folders.count == 1 ? "for “\(folders[0].lastPathComponent)”" : "for \(folders.count) folders"
        let subtitle = NSTextField(labelWithString: target)
        subtitle.font = .systemFont(ofSize: 13)
        subtitle.textColor = .secondaryLabelColor
        subtitle.lineBreakMode = .byTruncatingMiddle
        subtitle.toolTip = folders.map(\.path).joined(separator: "\n")
        let titles = NSStackView(views: [title, subtitle])
        titles.orientation = .vertical
        titles.alignment = .leading
        titles.spacing = 1
        let header = NSStackView(views: [folderIcon, titles])
        header.spacing = 12
        titles.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        // Search
        searchField.placeholderString = "Search your library, symbols & emoji, and macOSicons"
        searchField.controlSize = .large
        searchField.font = .systemFont(ofSize: 15)
        searchField.delegate = self
        searchField.sendsSearchStringImmediately = false
        searchField.target = self
        searchField.action = #selector(searchChanged)

        // Tabs, one per source, with counts.
        let tabSpecs: [(String, String)] = [("Library", "icloud"), ("Symbols & Emoji", "face.smiling"), ("macOSicons", "globe")]
        tabPills = tabSpecs.enumerated().map { i, t in
            let pill = Pill(t.0, symbolName: t.1, tint: .controlAccentColor, kind: .segment, isOn: i == currentTab,
                            height: 22, target: self, action: #selector(tabClicked(_:)))
            pill.tag = i
            return pill
        }
        tabPills[0].toolTip = "Icons in your icon library folder (choose it with the settings button)"
        tabPills[1].toolTip = "An SF Symbol or emoji on a standard folder, in a Finder colour"
        tabPills[2].toolTip = "Search macosicons.com (only searched while this tab is open, to save your allowance)"
        tabTrack = SegmentTrack(tabPills)

        // Options for the current tab, on the right of the same row.
        smartPill = Pill("Smart", symbolName: "sparkle.magnifyingglass", tint: .systemOrange, kind: .segment,
                         isOn: settings.smart, height: 22, target: self, action: #selector(modeChanged(_:)))
        exactPill = Pill("Exact", symbolName: "textformat", tint: .systemOrange, kind: .segment,
                         isOn: !settings.smart, height: 22, target: self, action: #selector(modeChanged(_:)))
        smartPill.toolTip = "Smart: also finds related icons – in your library using Apple Intelligence on this Mac, and on macOSicons by what icons look like"
        exactPill.toolTip = "Exact: matches icon names only"
        modeTrack = SegmentTrack([smartPill, exactPill])
        filtersButton = Pill("Filters", symbolName: "line.3.horizontal.decrease", tint: .systemGray, kind: .momentary,
                             target: self, action: #selector(showFilters(_:)))
        filtersButton.toolTip = "Filter macOSicons results"
        generateButton = Pill("Generate", symbolName: "wand.and.stars", tint: .systemGray, kind: .momentary,
                              target: self, action: #selector(generateClicked(_:)))
        generateButton.toolTip = "Create new folder icons with macOSicons’ AI (uses your AI allowance)"
        emojiButton = Pill("Create Emoji", symbolName: "wand.and.stars", tint: .systemGray, kind: .momentary,
                           target: self, action: #selector(createEmojiClicked(_:)))
        emojiButton.toolTip = "Create a custom emoji for the folder with Apple Intelligence (Apple sets a daily limit). If Done doesn’t respond, click Cancel and try again."
        searchModeButton = Pill(settings.smart ? "Smart" : "Exact", symbolName: "line.3.horizontal.decrease", tint: .systemGray,
                                kind: .momentary, target: self, action: #selector(showSearchMode(_:)))
        searchModeButton.toolTip = "Smart finds related icons too; Exact matches names only"
        makeTagChips()
        tagsButton = NSButton(title: "Tags", target: self, action: #selector(showTags(_:)))
        tagsButton.bezelStyle = .rounded
        tagsButton.controlSize = .large
        tagsButton.imagePosition = .imageLeading
        glassify(tagsButton)
        tagsButton.toolTip = "Finder tags for this folder"
        updateTagsButton()
        optionsRow.orientation = .horizontal
        optionsRow.alignment = .centerY
        optionsRow.spacing = 8
        updateFiltersTitle()

        let tabRow = NSStackView(views: [tabTrack, NSView(), optionsRow])
        tabRow.orientation = .horizontal
        tabRow.alignment = .centerY
        tabRow.distribution = .fill
        tabRow.views[1].setContentHuggingPriority(.defaultLow, for: .horizontal)

        suggestionRow.orientation = .horizontal
        suggestionRow.alignment = .centerY
        suggestionRow.spacing = 6

        // Grid
        let layout = NSCollectionViewFlowLayout()
        layout.itemSize = NSSize(width: 128, height: 150)
        layout.minimumInteritemSpacing = 6
        layout.minimumLineSpacing = 6
        layout.sectionInset = NSEdgeInsets(top: 14, left: 14, bottom: 14, right: 14)
        collectionView.collectionViewLayout = layout
        collectionView.register(IconItem.self, forItemWithIdentifier: IconItem.id)
        collectionView.register(SectionHeader.self, forSupplementaryViewOfKind: NSCollectionView.elementKindSectionHeader,
                                withIdentifier: SectionHeader.id)
        collectionView.dataSource = self
        collectionView.delegate = self
        collectionView.isSelectable = true
        collectionView.allowsEmptySelection = true
        collectionView.backgroundColors = [.clear]
        let doubleClick = NSClickGestureRecognizer(target: self, action: #selector(doubleClicked(_:)))
        doubleClick.numberOfClicksRequired = 2
        doubleClick.delaysPrimaryMouseButtonEvents = false
        collectionView.addGestureRecognizer(doubleClick)
        collectionView.menuProvider = { [weak self] path in self?.contextMenu(for: path) }

        let scroll = NSScrollView()
        scroll.documentView = collectionView
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.automaticallyAdjustsContentInsets = false

        let gridBackground = NSBox()
        gridBackground.boxType = .custom
        gridBackground.cornerRadius = 16
        gridBackground.borderWidth = 0
        gridBackground.fillColor = NSColor.controlBackgroundColor.withAlphaComponent(0.55)

        emptyLabel.font = .systemFont(ofSize: 14)
        emptyLabel.textColor = .tertiaryLabelColor
        emptyLabel.alignment = .center
        emptyLabel.isHidden = true

        // Status + footer
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        statusLabel.font = .systemFont(ofSize: 11)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.lineBreakMode = .byTruncatingTail
        statusLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let status = NSStackView(views: [spinner, statusLabel])
        status.spacing = 6

        let chooseButton = button("Choose File…", symbolName: "photo.on.rectangle", target: self, action: #selector(chooseFile))
        let removeButton = button("Remove Icon", symbolName: "arrow.uturn.backward", target: self, action: #selector(removeIcon))
        // Red, like macOS's own destructive buttons.
        removeButton.hasDestructiveAction = true
        // Text only, like macOS's own red buttons.
        removeButton.image = nil
        removeButton.imagePosition = .noImage
        removeButton.attributedTitle = NSAttributedString(string: removeButton.title, attributes: [
            .foregroundColor: NSColor.systemRed, .font: removeButton.font ?? NSFont.systemFont(ofSize: NSFont.systemFontSize)])
        // Only offered when there's a custom icon to remove (on any of the chosen folders).
        removeButton.isHidden = !folders.contains(where: hasCustomIcon)
        let settingsButton = NSButton(image: symbol("gearshape", size: 14) ?? NSImage(), target: self, action: #selector(showSettings(_:)))
        settingsButton.bezelStyle = .rounded
        settingsButton.controlSize = .large
        glassify(settingsButton)
        settingsButton.toolTip = "Settings: macOSicons API key and icon library folder"
        settingsButton.setAccessibilityLabel("Settings")
        let cancelButton = NSButton(title: "Cancel", target: self, action: #selector(cancel))
        cancelButton.controlSize = .large
        glassify(cancelButton)
        cancelButton.keyEquivalent = "\u{1b}"
        applyButton = NSButton(title: "Apply Icon", target: self, action: #selector(applySelected))
        applyButton.controlSize = .large
        glassify(applyButton, tint: .controlAccentColor)
        applyButton.keyEquivalent = "\r"
        applyButton.isEnabled = false

        let left = NSStackView(views: [settingsButton, chooseButton, removeButton])
        let right = NSStackView(views: [cancelButton, applyButton])

        usageMeter = NSStackView(views: [searchesBar, generationsBar])
        usageMeter.spacing = 16
        usageMeter.isHidden = true
        for v in [header, tagsButton, searchField, tabRow, suggestionRow, gridBackground, scroll, emptyLabel, status, usageMeter, left, right] as [NSView] {
            v.translatesAutoresizingMaskIntoConstraints = false
            root.addSubview(v)
        }
        let pad: CGFloat = 20
        NSLayoutConstraint.activate([
            folderIcon.widthAnchor.constraint(equalToConstant: 48),
            folderIcon.heightAnchor.constraint(equalToConstant: 48),
            tagBadge.widthAnchor.constraint(equalToConstant: 32),
            tagBadge.heightAnchor.constraint(equalToConstant: 16),
            tagBadge.trailingAnchor.constraint(equalTo: folderIcon.trailingAnchor, constant: 3),
            tagBadge.bottomAnchor.constraint(equalTo: folderIcon.bottomAnchor, constant: 2),
            header.topAnchor.constraint(equalTo: root.topAnchor, constant: 38),
            header.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: pad),
            header.trailingAnchor.constraint(lessThanOrEqualTo: tagsButton.leadingAnchor, constant: -16),
            // The Tags button sits in the header so it's there on every tab.
            tagsButton.centerYAnchor.constraint(equalTo: header.centerYAnchor),
            tagsButton.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -pad),

            searchField.topAnchor.constraint(equalTo: header.bottomAnchor, constant: 16),
            searchField.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: pad),
            searchField.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -pad),

            tabRow.topAnchor.constraint(equalTo: searchField.bottomAnchor, constant: 10),
            tabRow.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: pad),
            tabRow.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -pad),
            tabRow.heightAnchor.constraint(equalToConstant: 26),

            suggestionRow.topAnchor.constraint(equalTo: tabRow.bottomAnchor, constant: 8),
            suggestionRow.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: pad),
            suggestionRow.trailingAnchor.constraint(lessThanOrEqualTo: root.trailingAnchor, constant: -pad),
            suggestionRow.heightAnchor.constraint(equalToConstant: 26),

            gridBackground.topAnchor.constraint(equalTo: suggestionRow.bottomAnchor, constant: 12),
            gridBackground.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: pad),
            gridBackground.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -pad),
            scroll.topAnchor.constraint(equalTo: gridBackground.topAnchor, constant: 2),
            scroll.leadingAnchor.constraint(equalTo: gridBackground.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: gridBackground.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: gridBackground.bottomAnchor, constant: -2),
            emptyLabel.centerXAnchor.constraint(equalTo: gridBackground.centerXAnchor),
            emptyLabel.centerYAnchor.constraint(equalTo: gridBackground.centerYAnchor),

            status.topAnchor.constraint(equalTo: gridBackground.bottomAnchor, constant: 8),
            status.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: pad + 4),
            status.trailingAnchor.constraint(lessThanOrEqualTo: usageMeter.leadingAnchor, constant: -12),
            usageMeter.centerYAnchor.constraint(equalTo: status.centerYAnchor),
            usageMeter.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -pad - 4),

            left.topAnchor.constraint(equalTo: status.bottomAnchor, constant: 10),
            left.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: pad),
            left.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -pad),
            right.centerYAnchor.constraint(equalTo: left.centerYAnchor),
            right.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -pad),
            right.leadingAnchor.constraint(greaterThanOrEqualTo: left.trailingAnchor, constant: 12),
        ])
        showOptions(for: currentTab)
    }

    // MARK: Tabs

    func showOptions(for tab: Int) {
        optionsRow.setViews(tab == 1 ? (canCreateEmoji ? [emojiButton] : []) : tab == 2 ? [filtersButton, generateButton] : [searchModeButton], in: .leading)
    }

    @objc func tabClicked(_ sender: Pill) { selectTab(sender.tag) }

    func selectTab(_ tab: Int) {
        currentTab = tab
        UserDefaults.standard.set(tab, forKey: "lastTab")
        for pill in tabPills { pill.isOn = pill.tag == tab }
        tabTrack.moveIndicator(animated: true)
        showOptions(for: tab)
        updateUsageMeter()
        collectionView.deselectAll(nil)
        collectionView.reloadData()
        updatePreview()
        updateEmpty()
        updateApplyButton()
        if tab == 2 { runSearch(immediately: true) } else { updateLocalStatus() }
    }

    /// The allowance bars show on the macOSicons tab once the numbers are known.
    func updateUsageMeter() {
        guard let usageMeter else { return }
        guard let usage, currentTab == 2 else { usageMeter.isHidden = true; return }
        searchesBar.limit = usage.limit; searchesBar.remaining = usage.remaining
        searchesBar.toolTip = "\(usage.remaining) of \(usage.limit) macOSicons searches left this month · resets \(usage.resetText)"
        if let left = usage.generateRemaining, let limit = usage.generateLimit {
            generationsBar.isHidden = false
            generationsBar.limit = limit; generationsBar.remaining = left
            generationsBar.toolTip = "\(left) of \(limit) AI-generated icons left this month · resets \(usage.resetText)"
        } else { generationsBar.isHidden = true }
        usageMeter.isHidden = false
    }

    func updateTabTitles() {
        tabPills[0].title = "Library \(library.count)"
        tabPills[1].title = "Symbols & Emoji \(decorations.count)"
        tabPills[2].title = remote.isEmpty ? "macOSicons" : "macOSicons \(remote.count)"
    }

    func updateEmpty() {
        let query = searchField.stringValue.trimmingCharacters(in: .whitespaces)
        switch currentTab {
        case 0: emptyLabel.stringValue = query.isEmpty ? "Your \(iconsDir.lastPathComponent) folder is empty" : "Nothing in your library matches “\(query)”"
        case 1: emptyLabel.stringValue = decorationsTask != nil ? "Finding symbols and emoji…" : "No symbols or emoji for “\(query)”"
        default: emptyLabel.stringValue = quotaExhausted ? quotaMessage
            : cachedKey == .some(nil) ? "Add your macOSicons API key to search online"
            : query.count < Self.minimumOnlineQueryLength
            ? "Type at least \(Self.minimumOnlineQueryLength) letters to search macOSicons" : "No macOSicons results for “\(query)”"
        }
        emptyLabel.isHidden = !list(currentTab).isEmpty
    }

    func updateLocalStatus() {
        switch currentTab {
        case 0: setStatus("\(library.count) in \(iconsDir.lastPathComponent)" + (settings.smart ? "  ·  Smart also finds related names" : ""), busy: false)
        case 1: setStatus("Symbols from macOS’s SF Symbols and Apple Intelligence  ·  double-click to apply", busy: false)
        default: break
        }
    }

    // MARK: Custom emoji (Symbols & Emoji tab)

    @objc func createEmojiClicked(_ sender: Pill) {
        #if canImport(ImagePlayground, _version: 198)
        guard #available(macOS 27.0, *), emojiMaker == nil else { return }
        let typed = searchField.stringValue.trimmingCharacters(in: .whitespaces)
        let subject = cleanText(typed.isEmpty ? (folders.first?.lastPathComponent ?? "") : typed, max: 100) ?? ""
        let maker = EmojiMaker()
        emojiMaker = maker
        maker.open(for: subject, in: window) { [weak self] data, name in
            guard let self else { return }
            self.emojiMaker = nil
            guard let data else {
                // Apple's Done button sometimes does nothing (macOS 27.3.1): its window makes the emoji but never
                // hands it over, mostly for the first one after launch. Cancel is the only way out.
                self.setStatus("No emoji added  ·  if Apple’s Done button didn’t respond, trying again usually works", busy: false); return
            }
            guard let emoji = largestImage(in: data) else {
                self.setStatus("Apple Intelligence didn’t return a usable emoji – please try again.", busy: false); return
            }
            let title = [cleanText(name, max: 60), subject].compactMap { $0 }.first { !$0.isEmpty } ?? "Custom emoji"
            let made = Candidate(name: title, detail: "Custom emoji", source: .customEmoji(emoji))
            made.notes = ["Made with Apple Intelligence", "Saved to your library when you apply it"]
            self.madeEmoji.insert(made, at: 0)
            self.decorations.insert(made, at: 0)
            self.collectionView.reloadSections(IndexSet(integer: 1))
            self.updateTabTitles()
            self.updateEmpty()
            self.collectionView.selectionIndexPaths = [IndexPath(item: 0, section: 1)]
            self.updatePreview(); self.updateApplyButton()
            self.loadThumbnail(made)
            self.setStatus("Created a custom emoji  ·  double-click to apply", busy: false)
        }
        #endif
    }

    // MARK: AI generation (macOSicons tab)

    @objc func generateClicked(_ sender: Pill) {
        guard !generating else { return }
        Task { @MainActor in
            self.setStatus("Checking your macOSicons allowance…", busy: true)
            guard let key = await self.apiKey() else {
                self.setStatus("Add your macOSicons API key in the settings menu to generate icons", busy: false); return
            }
            // Always re-check: generation is the costly part, so the numbers shown must be current.
            if let fresh = await searchUsage(apiKey: key) { self.usage = fresh; self.usageChecked = true }
            self.setStatus("", busy: false)
            let left = self.usage?.generateRemaining
            if left == 0 {
                self.setStatus("No AI icons left – they reset on \(self.usage?.resetText ?? "the 1st")", busy: false)
                return
            }
            let subject = self.searchField.stringValue.trimmingCharacters(in: .whitespaces)
            let defaultPrompt = (subject.isEmpty ? (self.folders.first?.lastPathComponent ?? "") : subject)
            guard let (prompt, count) = self.askGenerateSettings(defaultPrompt: defaultPrompt, left: left) else { return }
            self.runGeneration(prompt: prompt, count: count, key: key)
        }
    }

    /// The prompt and how many to make, with the cost made clear. nil if cancelled.
    func askGenerateSettings(defaultPrompt: String, left: Int?) -> (String, Int)? {
        let alert = NSAlert()
        alert.messageText = "Generate folder icons with AI"
        var info = "macOSicons will draw new folder icons from your description. Each icon uses one AI generation"
        if let left, let limit = usage?.generateLimit {
            info += ": you have \(left) of \(limit) left until \(usage?.resetText ?? "next month")."
        } else { info += " from your monthly allowance." }
        alert.informativeText = info + " New icons are saved to your library."
        let field = NSTextField(string: defaultPrompt)
        field.placeholderString = "Describe the icon, e.g. a dumbbell"
        let countPopup = NSPopUpButton()
        let maxCount = min(4, left ?? 4)
        for n in 1...max(1, maxCount) { countPopup.addItem(withTitle: n == 1 ? "1 icon" : "\(n) icons") }
        countPopup.selectItem(at: min(1, maxCount - 1))
        let countLabel = NSTextField(labelWithString: "Make:")
        let row = NSStackView(views: [countLabel, countPopup])
        let stack = NSStackView(views: [field, row])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.frame = NSRect(x: 0, y: 0, width: 300, height: 56)
        field.widthAnchor.constraint(equalToConstant: 300).isActive = true
        alert.accessoryView = stack
        alert.addButton(withTitle: "Generate")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field
        guard alert.runModal() == .alertFirstButtonReturn,
              let prompt = cleanText(field.stringValue, max: 300), !prompt.isEmpty else { return nil }
        return (prompt, countPopup.indexOfSelectedItem + 1)
    }

    func runGeneration(prompt: String, count: Int, key: String) {
        generating = true
        setStatus(count == 1 ? "Generating an icon for “\(prompt)”… this can take a minute"
                             : "Generating \(count) icons for “\(prompt)”… this can take a minute", busy: true)
        Task { @MainActor in
            defer { self.generating = false }
            do {
                let urls = try await generateFolderIcons(prompt: prompt, count: count, apiKey: key)
                if var u = self.usage, let r = u.generateRemaining { u.generateRemaining = max(0, r - urls.count); self.usage = u }
                var made: [Candidate] = []
                for (i, url) in urls.enumerated() {
                    self.setStatus("Saving generated icon \(i + 1) of \(urls.count)…", busy: true)
                    let (data, status) = try await fetch(URLRequest(url: url), maxBytes: Limits.iconBytes)
                    guard (200..<300).contains(status), let kind = imageKind(of: data), safeImage(from: data) != nil else { continue }
                    let name = "Folder " + prompt.prefix(40).capitalized
                    let saved = try saveToLibrary(data, name: name, kind: kind)
                    made.append(Candidate(name: saved.deletingPathExtension().lastPathComponent,
                                          detail: "Generated  ·  in your library", source: .local(saved)))
                }
                guard !made.isEmpty else { throw AppError("The generated icons couldn’t be downloaded.") }
                self.remote = made + self.remote
                self.reload(onlyRemote: true)
                if let first = made.first, let i = self.remote.firstIndex(where: { $0 === first }) {
                    self.collectionView.selectionIndexPaths = [IndexPath(item: i, section: Self.remoteSection)]
                    self.updatePreview(); self.updateApplyButton()
                }
                let status = made.count == 1 ? "Generated 1 icon and saved it to your library" : "Generated \(made.count) icons and saved them to your library"
                self.setStatus(status, busy: false)
            } catch is QuotaUsedUp {
                if var u = self.usage { u.generateRemaining = 0; self.usage = u }
                self.setStatus("No AI icons left – they reset on \(self.usage?.resetText ?? "the 1st")", busy: false)
            } catch {
                self.setStatus(error.localizedDescription, busy: false)
            }
        }
    }

    // MARK: Filters menu (macOSicons tab)

    func updateFiltersTitle() {
        let count = [settings.macOSOnly, settings.liquidGlass, settings.darkMode, settings.officialOnly].filter { $0 }.count
        filtersButton.title = (settings.smart ? "Smart" : "Exact") + (count == 0 ? "" : "  ·  \(count) filter" + (count == 1 ? "" : "s"))
    }

    func addSearchModeItems(to menu: NSMenu) {
        let header = NSMenuItem(title: "Search", action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)
        for (title, sym, smart) in [("Smart – also related icons", "sparkle.magnifyingglass", true), ("Exact – names only", "textformat", false)] {
            let item = menu.addItem(withTitle: title, action: #selector(searchModeChosen(_:)), keyEquivalent: "")
            item.target = self
            item.state = settings.smart == smart ? .on : .off
            item.tag = smart ? 1 : 0
            item.image = symbol(sym, size: 13)
        }
    }

    @objc func showSearchMode(_ sender: Pill) {
        let menu = NSMenu()
        addSearchModeItems(to: menu)
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.height + 4), in: sender)
    }

    @objc func searchModeChosen(_ item: NSMenuItem) {
        guard settings.smart != (item.tag == 1) else { return }
        modeChanged(item.tag == 1 ? smartPill : exactPill)
        searchModeButton.title = settings.smart ? "Smart" : "Exact"
        updateFiltersTitle()
    }

    @objc func showFilters(_ sender: Pill) {
        let menu = NSMenu()
        addSearchModeItems(to: menu)
        menu.addItem(.separator())
        let filtersHeader = NSMenuItem(title: "Show", action: nil, keyEquivalent: "")
        filtersHeader.isEnabled = false
        menu.addItem(filtersHeader)
        let items: [(String, String, Bool, Int)] = [
            ("macOS only (hide iOS icons)", "laptopcomputer", settings.macOSOnly, 1),
            ("Liquid Glass style", "drop.fill", settings.liquidGlass, 2),
            ("Dark mode icons", "moon.fill", settings.darkMode, 3),
            ("Official app icons only", "checkmark.seal.fill", settings.officialOnly, 4),
        ]
        for (title, sym, on, tag) in items {
            let item = menu.addItem(withTitle: title, action: #selector(filterToggled(_:)), keyEquivalent: "")
            item.target = self
            item.state = on ? .on : .off
            item.tag = tag
            item.image = symbol(sym, size: 13)
        }
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.height + 4), in: sender)
    }

    @objc func filterToggled(_ item: NSMenuItem) {
        switch item.tag {
        case 1: settings.macOSOnly.toggle()
        case 2: settings.liquidGlass.toggle()
        case 3: settings.darkMode.toggle()
        case 4: settings.officialOnly.toggle()
        default: break
        }
        settings.save()
        updateFiltersTitle()
        runSearch(immediately: true)
    }

    // MARK: Live preview

    var selectedCandidate: Candidate? {
        guard let path = collectionView.selectionIndexPaths.first, path.item < candidates(in: path.section).count else { return nil }
        return candidates(in: path.section)[path.item]
    }

    /// Show the selected icon in the header, as the folder will look; the folder's own icon otherwise.
    func updatePreview() {
        let image = selectedCandidate?.image ?? originalFolderIcon
        if folderIcon.image !== image {
            NSAnimationContext.runAnimationGroup { ctx in
                ctx.duration = 0.15
                folderIcon.animator().image = image
            }
        }
    }

    func show() {
        window.center()
        window.makeKeyAndOrderFront(nil)
        window.makeFirstResponder(searchField)
        NSApp.activate(ignoringOtherApps: true)
    }

    // MARK: Apple Intelligence suggestions

    /// Ask Apple Intelligence for ideas: from the folder name, or around a search the person typed.
    func loadSuggestions(for query: String? = nil) {
        guard let folder = folders.first else { return }
        ideasTask?.cancel()
        ideasGeneration += 1
        let gen = ideasGeneration
        ideasQuery = query?.lowercased()
        let ideasLabel = { rowLabel("Ideas", symbolName: "sparkles", tint: .systemPurple) }
        let thinking = NSTextField(labelWithString: query == nil ? "Apple Intelligence is thinking…"
                                                                 : "Thinking of ideas like “\(query!)”…")
        thinking.font = .systemFont(ofSize: 12)
        thinking.textColor = .tertiaryLabelColor
        suggestionRow.setViews([ideasLabel(), thinking], in: .leading)
        ideasTask = Task { @MainActor in
            let terms = await suggestSearchTerms(for: folder, searchedFor: query)
            guard gen == self.ideasGeneration, !Task.isCancelled else { return }   // a newer request replaced this one
            guard !terms.isEmpty else {
                let hint = NSTextField(labelWithString: query == nil
                    ? "Try searching for what’s inside the folder, e.g. “camera” or “invoice”."
                    : "No ideas for that one – try another word.")
                hint.font = .systemFont(ofSize: 12)
                hint.textColor = .tertiaryLabelColor
                self.suggestionRow.setViews([ideasLabel(), hint], in: .leading)
                return
            }
            let pills = terms.map { term -> Pill in
                let pill = Pill(term, symbolName: nil, tint: .systemGray, kind: .momentary,
                                target: self, action: #selector(self.suggestionClicked(_:)))
                pill.toolTip = "Search for “\(term)”"
                return pill
            }
            self.suggestionRow.setViews([ideasLabel()] + pills, in: .leading)
            self.ideaTerms = terms
            if self.settings.smart { self.refreshLibrary() }
        }
    }

    @objc func suggestionClicked(_ sender: Pill) {
        searchField.stringValue = sender.title
        runSearch(immediately: true)
    }

    // MARK: Searching

    @objc func searchChanged() { runSearch(immediately: false) }
    func controlTextDidChange(_ obj: Notification) { runSearch(immediately: false) }

    func runSearch(immediately: Bool) {
        searchTask?.cancel()
        generation += 1
        let gen = generation
        let query = String(searchField.stringValue.trimmingCharacters(in: .whitespaces).prefix(100))
        searchTask = Task { @MainActor in
            if !immediately {
                try? await Task.sleep(nanoseconds: 800_000_000)   // wait for a pause in typing
                if Task.isCancelled { return }
                // A new typed search gets its own ideas (clicking an idea or a filter keeps the current ones).
                let folderTerm = self.folders.first.map(searchTerm(for:))?.lowercased()
                if query.count >= 3, query.lowercased() != self.ideasQuery, query.lowercased() != folderTerm {
                    self.loadSuggestions(for: query)
                }
                if query.count >= 2, query.lowercased() != folderTerm, self.decorationsQuery != .some(query.lowercased()) {
                    self.loadDecorations(for: query)
                }
            }
            if query.lowercased() != self.libraryPicksQuery { self.libraryPicks = [] }
            self.library = localCandidates(matching: query, smart: self.settings.smart, related: self.ideaTerms,
                                           picks: self.libraryPicks)
            if self.settings.smart, query.count >= 3, query.lowercased() != self.libraryPicksQuery {
                self.loadLibraryPicks(for: query)
            }
            self.remote = []
            self.reload()
            // First search: if the library has nothing, open on Symbols & Emoji instead.
            if self.firstSearch {
                self.firstSearch = false
                if self.currentTab == 0 && self.library.isEmpty { self.selectTab(1); return }
            }
            // macOSicons is only searched while its tab is open, to save the monthly allowance.
            guard self.currentTab == 2 else { self.updateLocalStatus(); return }
            guard query.count >= Self.minimumOnlineQueryLength else {
                self.setStatus("Type at least \(Self.minimumOnlineQueryLength) letters to search macOSicons", busy: false)
                return
            }
            if self.quotaExhausted {
                self.updateEmpty()
                self.setStatus(self.quotaMessage, busy: false)
                return
            }
            let cacheKey = "\(self.settings.smart)|\(self.settings.filters.joined(separator: "&"))|\(query.lowercased())"
            if let cached = self.remoteCache[cacheKey] {
                self.show(results: cached)
                return
            }
            // Until results arrive (the Keychain may be asking first), say so rather than "no results".
            self.emptyLabel.stringValue = "Searching macOSicons…"
            self.setStatus(self.settings.smart ? "Smart-searching macOSicons…" : "Searching macOSicons…", busy: true)
            guard let key = await self.apiKey(), gen == self.generation else {
                if gen != self.generation { return }
                self.updateEmpty()
                self.setStatus("Add your macOSicons API key to search online too", busy: false)
                return
            }
            // Check the monthly allowance first, so a used-up allowance doesn't waste a request.
            if !self.usageChecked {
                self.usageChecked = true
                self.usage = await searchUsage(apiKey: key)
                guard gen == self.generation, !Task.isCancelled else { return }
                if let usage = self.usage, usage.remaining == 0 {
                    self.quotaExhausted = true
                    self.updateEmpty()
                    self.setStatus(self.quotaMessage, busy: false)
                    return
                }
            }
            // macOSicons allows 2 searches a second: keep at least 0.6 s between them.
            let wait = 0.6 - Date().timeIntervalSince(self.lastRemoteSearch)
            if wait > 0 {
                try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
                if Task.isCancelled || gen != self.generation { return }
            }
            self.lastRemoteSearch = Date()
            self.setStatus(self.settings.smart ? "Smart-searching macOSicons…" : "Searching macOSicons…", busy: true)
            do {
                var results: RemoteResults
                do {
                    results = try await remoteCandidates(matching: query, apiKey: key, settings: self.settings)
                } catch is RateLimited {
                    // Over 2 searches a second: wait a moment and try once more.
                    try? await Task.sleep(nanoseconds: 1_200_000_000)
                    guard gen == self.generation, !Task.isCancelled else { return }
                    self.lastRemoteSearch = Date()
                    do {
                        results = try await remoteCandidates(matching: query, apiKey: key, settings: self.settings)
                    } catch is RateLimited {
                        throw AppError("macOSicons is busy (limit is 2 searches a second) – try again in a moment.")
                    }
                }
                self.remoteCache[cacheKey] = results
                if var u = self.usage { u.used += 1; u.remaining = max(0, u.remaining - 1); self.usage = u }
                guard gen == self.generation else { return }
                self.show(results: results)
            } catch is QuotaExhausted {
                self.quotaExhausted = true
                if var u = self.usage { u.remaining = 0; self.usage = u }
                guard gen == self.generation else { return }
                self.updateEmpty()
                self.setStatus(self.quotaMessage, busy: false)
            } catch {
                guard gen == self.generation, !Task.isCancelled else { return }
                self.setStatus(error.localizedDescription, busy: false)
            }
        }
    }

    /// Re-run the library part of the search (e.g. when ideas or icon labels arrive), without going online.
    func refreshLibrary() {
        let query = String(searchField.stringValue.trimmingCharacters(in: .whitespaces).prefix(100))

        library = localCandidates(matching: query, smart: settings.smart, related: ideaTerms, picks: libraryPicks)

        collectionView.reloadSections(IndexSet(integer: 0))
        updateApplyButton()
        updateTabTitles()
        updateEmpty()
        for candidate in library { loadThumbnail(candidate) }
        if currentTab == 0 { updateLocalStatus() }
    }

    /// Fill the Symbols & Emoji section for the folder name (nil) or a typed search.
    func loadDecorations(for query: String?) {
        decorationsTask?.cancel()
        decorationsQuery = .some(query?.lowercased())
        let folder = folders.first
        defer { if currentTab == 1 { updateEmpty() } }
        decorationsTask = Task { @MainActor in
            let found = await suggestDecorations(for: folder, searchedFor: query)
            guard !Task.isCancelled, self.decorationsQuery == .some(query?.lowercased()) else { return }
            self.decorations = self.madeEmoji + found.map {
                let c = Candidate(name: $0.displayName, detail: $0.kind == .sym ? "SF Symbol" : "Emoji \($0.value)", source: .decoration($0))
                c.notes = [$0.kind == .sym ? "SF Symbol “\($0.value)”" : "Emoji \($0.value)",
                           "Tags with a colour also colour the folder"]
                return c
            }
            self.decorationsTask = nil
            self.collectionView.reloadSections(IndexSet(integer: 1))
            self.updateTabTitles()
            self.updateEmpty()
            for c in self.decorations { self.loadThumbnail(c) }
        }
    }

    /// The row of your Finder tags. Selected ones are on all the chosen folders.
    /// Your Finder tags. Selected ones are on all the chosen folders.
    func makeTagChips() {
        let onFolders = folders.map { tagEntries(of: $0).map(tagName) }
        let common = onFolders.dropFirst().reduce(Set(onFolders.first ?? [])) { $0.intersection($1) }
        var names: [String] = []
        var candidates = finderFavouriteTags() + onFolders.flatMap { $0 }
        if candidates.isEmpty { candidates = FolderColour.allCases.dropFirst().map(\.name) }
        for n in candidates where !names.contains(where: { $0.caseInsensitiveCompare(n) == .orderedSame }) { names.append(n) }
        tagChips = names.map { name in
            let chip = TagChip(name, colour: TagColours.colour(for: name), target: self, action: #selector(tagToggled(_:)))
            chip.isOn = common.contains(name)
            chip.menu = colourMenu(for: chip)
            return chip
        }
        tagBadge.colours = tagChips.filter { $0.isOn && $0.colour != .none }.map(\.colour)
    }

    /// The button shows the selected tags' dots and names, e.g. "● ● Finance, Household".
    func updateTagsButton() {
        guard let tagsButton else { return }
        let on = tagChips.filter(\.isOn)
        tagsButton.title = on.isEmpty ? "Tags" : on.count <= 2 ? on.map(\.name).joined(separator: ", ") : "\(on.count) tags"
        let colours = on.map(\.colour).prefix(4)
        tagsButton.image = colours.isEmpty ? symbol("tag", size: 13) : NSImage(size: NSSize(width: 8 + CGFloat(colours.count - 1) * 7 + 4, height: 12), flipped: false) { rect in
            for (i, c) in colours.enumerated() {
                let dot = NSRect(x: 1 + CGFloat(i) * 7, y: 1, width: 10, height: 10)
                NSColor.windowBackgroundColor.setFill(); NSBezierPath(ovalIn: dot.insetBy(dx: -1, dy: -1)).fill()
                if c == .none {
                    NSColor.secondaryLabelColor.setStroke(); let r = NSBezierPath(ovalIn: dot.insetBy(dx: 0.75, dy: 0.75)); r.lineWidth = 1.5; r.stroke()
                } else { c.color.setFill(); NSBezierPath(ovalIn: dot).fill() }
            }
            return true
        }
        tagsButton.toolTip = on.isEmpty ? "Finder tags for this folder" : "Tags: " + on.map(\.name).joined(separator: ", ")
    }

    @objc func showTags(_ sender: NSButton) {
        if tagPopover.isShown { tagPopover.close(); return }
        let list = NSStackView(views: tagChips)
        list.orientation = .vertical
        list.alignment = .leading
        list.spacing = 6
        let hint = NSTextField(wrappingLabelWithString: "Click to add or remove.\nRight-click to set a colour.")
        hint.font = .systemFont(ofSize: 11)
        hint.textColor = .secondaryLabelColor
        let stack = NSStackView(views: [list, hint])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 14, left: 14, bottom: 14, right: 14)
        // Size the popover to its contents, so nothing is cut off.
        let width = max(180, (tagChips.map { $0.fittingSize.width }.max() ?? 0) + 28)
        hint.preferredMaxLayoutWidth = width - 28
        stack.widthAnchor.constraint(equalToConstant: width).isActive = true
        stack.layoutSubtreeIfNeeded()
        let controller = NSViewController()
        controller.view = stack
        controller.preferredContentSize = NSSize(width: width, height: stack.fittingSize.height)
        tagPopover.contentViewController = controller
        tagPopover.behavior = .transient
        tagPopover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .maxY)
    }

    func colourMenu(for chip: TagChip) -> NSMenu {
        let menu = NSMenu()
        let title = NSMenuItem(title: "Colour of “\(chip.name)” (match Finder)", action: nil, keyEquivalent: "")
        title.isEnabled = false
        menu.addItem(title)
        for c in [FolderColour.none, .red, .orange, .yellow, .green, .blue, .purple, .grey] {
            let item = NSMenuItem(title: c.name, action: #selector(tagColourChosen(_:)), keyEquivalent: "")
            item.target = self
            item.image = colourSwatch(c)
            item.representedObject = [chip.name, c.rawValue] as [Any]
            item.state = chip.colour == c ? .on : .off
            menu.addItem(item)
        }
        return menu
    }

    @objc func tagToggled(_ chip: TagChip) {
        chip.isOn.toggle()
        if chip.isOn { tagsRemoved.remove(chip.name); tagsAdded.insert(chip.name) }
        else { tagsAdded.remove(chip.name); tagsRemoved.insert(chip.name) }
        tagsChanged()
    }

    @objc func tagColourChosen(_ item: NSMenuItem) {
        guard let info = item.representedObject as? [Any], let name = info.first as? String,
              let raw = info.last as? Int, let c = FolderColour(rawValue: raw),
              let chip = tagChips.first(where: { $0.name == name }) else { return }
        TagColours.set(c, for: name)
        chip.colour = c
        chip.menu = colourMenu(for: chip)
        tagsChanged()
    }

    /// Update the header dots and redraw the symbol and emoji previews in the new colour.
    func tagsChanged() {
        tagBadge.colours = tagChips.filter { $0.isOn && $0.colour != .none }.map(\.colour)
        updateTagsButton()
        let selected = collectionView.selectionIndexPaths
        for c in decorations { c.image = nil; c.loading = false }
        collectionView.reloadSections(IndexSet(integer: 1))
        collectionView.selectionIndexPaths = selected
        for c in decorations { loadThumbnail(c) }
    }

    /// Add and remove the tags you changed; returns the folders that failed.
    func applyTagChanges() -> [String] {
        guard tagsTouched else { return [] }
        let adding = tagChips.filter { $0.isOn && tagsAdded.contains($0.name) }.map(\.name)
        return folders.filter { !updateTags(on: $0, adding: adding, removing: tagsRemoved) }.map(\.lastPathComponent)
    }

    /// Ask Apple Intelligence (on this Mac) which library icons suit the search, then add them.
    func loadLibraryPicks(for query: String) {
        picksTask?.cancel()
        libraryPicksQuery = query.lowercased()
        let names = ((try? FileManager.default.contentsOfDirectory(at: iconsDir, includingPropertiesForKeys: nil,
                                                                   options: [.skipsHiddenFiles])) ?? [])
            .filter { imageExtensions.contains($0.pathExtension.lowercased()) }
            .map { $0.deletingPathExtension().lastPathComponent }
        let folder = folders.first
        picksTask = Task { @MainActor in
            let picks = await smartLibraryPicks(for: query, folder: folder, names: names)
            guard !Task.isCancelled, self.libraryPicksQuery == query.lowercased() else { return }
            self.libraryPicks = picks
            if !picks.isEmpty { self.refreshLibrary() }
        }
    }

    func show(results: RemoteResults) {
        remote = results.candidates
        reload(onlyRemote: true)
        var status = "\(results.candidates.count)"
        if let total = results.total, total > results.candidates.count { status += " of \(total)" }
        status += " on macOSicons"
        if results.smartFellBack { status += "  ·  smart search unavailable, matched names only" }
        if results.candidates.isEmpty && !settings.filters.isEmpty { status += "  ·  try turning off some filters" }
        setStatus(status, busy: false)
    }

    func reload(onlyRemote: Bool = false) {
        if onlyRemote {
            collectionView.reloadSections(IndexSet(integer: Self.remoteSection))
        } else {
            collectionView.reloadData()
        }
        updateApplyButton()
        updatePreview()
        updateTabTitles()
        updateEmpty()
        for candidate in library + decorations + remote { loadThumbnail(candidate) }
    }

    func setStatus(_ text: String, busy: Bool) {
        statusLabel.stringValue = text
        busy ? spinner.startAnimation(nil) : spinner.stopAnimation(nil)
    }

    func loadThumbnail(_ candidate: Candidate) {
        guard candidate.image == nil, !candidate.loading else { return }
        candidate.loading = true
        Task { @MainActor in
            var image: NSImage?
            switch candidate.source {
            case .local(let url):
                image = await Task.detached { safeImage(at: url) }.value
            case .remote(_, let thumb):
                if let thumb, let (data, status) = try? await fetch(URLRequest(url: thumb), maxBytes: Limits.thumbnailBytes),
                   (200..<300).contains(status) {
                    image = safeImage(from: data)
                }
            case .decoration(let decoration):
                image = DecorationPreviews.image(for: decoration, colour: self.colour)
            case .customEmoji(let emoji):
                if let rep = folderImage(withEmoji: emoji, colour: self.colour, side: 256) {
                    image = NSImage(size: rep.size); image?.addRepresentation(rep)
                }
            }
            candidate.image = image ?? NSWorkspace.shared.icon(for: .folder)
            for section in 0...2 {
                if let index = self.candidates(in: section).firstIndex(where: { $0 === candidate }),
                   let item = self.collectionView.item(at: IndexPath(item: index, section: section)) as? IconItem {
                    item.setImage(candidate.image, animated: true)
                }
            }
            if self.selectedCandidate === candidate { self.updatePreview() }
        }
    }

    // MARK: Collection view

    func numberOfSections(in cv: NSCollectionView) -> Int { 3 }

    func collectionView(_ cv: NSCollectionView, numberOfItemsInSection section: Int) -> Int {
        candidates(in: section).count
    }

    func collectionView(_ cv: NSCollectionView, itemForRepresentedObjectAt indexPath: IndexPath) -> NSCollectionViewItem {
        let item = cv.makeItem(withIdentifier: IconItem.id, for: indexPath) as! IconItem
        let candidate = candidates(in: indexPath.section)[indexPath.item]
        item.setImage(candidate.image, animated: false)
        item.titleLabel.stringValue = candidate.name
        item.detailLabel.stringValue = candidate.detail
        item.detailLabel.isHidden = candidate.detail.isEmpty
        item.view.setAccessibilityElement(true)
        item.view.setAccessibilityRole(.button)
        item.view.setAccessibilityLabel(candidate.detail.isEmpty ? candidate.name : "\(candidate.name), \(candidate.detail)")
        item.view.toolTip = ([candidate.name] + candidate.notes + (candidate.notes.isEmpty && !candidate.detail.isEmpty ? [candidate.detail] : []))
            .joined(separator: "\n")
        return item
    }

    func collectionView(_ cv: NSCollectionView, viewForSupplementaryElementOfKind kind: NSCollectionView.SupplementaryElementKind,
                        at indexPath: IndexPath) -> NSView {
        let header = cv.makeSupplementaryView(ofKind: kind, withIdentifier: SectionHeader.id, for: indexPath) as! SectionHeader
        header.label.stringValue = Self.sectionTitles[indexPath.section]
        header.iconView.image = symbol(Self.sectionSymbols[indexPath.section], size: 12, weight: .semibold)
        header.countLabel.stringValue = "\(candidates(in: indexPath.section).count)"
        return header
    }

    func collectionView(_ cv: NSCollectionView, layout: NSCollectionViewLayout,
                        referenceSizeForHeaderInSection section: Int) -> NSSize {
        .zero   // the tabs say what's shown
    }

    func collectionView(_ cv: NSCollectionView, didSelectItemsAt indexPaths: Set<IndexPath>) { updateApplyButton(); updatePreview() }
    func collectionView(_ cv: NSCollectionView, didDeselectItemsAt indexPaths: Set<IndexPath>) { updateApplyButton(); updatePreview() }

    func updateApplyButton() { applyButton.isEnabled = !collectionView.selectionIndexPaths.isEmpty }

    @objc func modeChanged(_ sender: Pill) {
        // Behaves like a two-way switch: whichever was clicked becomes the selected mode.
        settings.smart = sender === smartPill
        smartPill.isOn = settings.smart
        exactPill.isOn = !settings.smart
        modeTrack.moveIndicator(animated: true)
        settings.save()
        runSearch(immediately: true)
    }

    func contextMenu(for path: IndexPath) -> NSMenu? {
        guard path.item < candidates(in: path.section).count else { return nil }
        let candidate = candidates(in: path.section)[path.item]
        collectionView.selectionIndexPaths = [path]
        updateApplyButton()
        let menu = NSMenu()
        menu.addItem(withTitle: "Apply Icon", action: #selector(applySelected), keyEquivalent: "").target = self
        if case .decoration = candidate.source {} else {
            let search = menu.addItem(withTitle: "Search for “\(candidate.name)”", action: #selector(searchForCandidate(_:)), keyEquivalent: "")
            search.target = self
            search.representedObject = candidate.name
        }
        if let url = candidate.designerURL {
            menu.addItem(.separator())
            let open = menu.addItem(withTitle: "Open Designer’s Page (\(url.host ?? ""))", action: #selector(openDesignerPage(_:)), keyEquivalent: "")
            open.target = self
            open.representedObject = url
        }
        if case .local(let file) = candidate.source {
            menu.addItem(.separator())
            let reveal = menu.addItem(withTitle: "Show in Finder", action: #selector(revealFile(_:)), keyEquivalent: "")
            reveal.target = self
            reveal.representedObject = file
        }
        return menu
    }

    @objc func searchForCandidate(_ item: NSMenuItem) {
        guard let name = item.representedObject as? String else { return }
        searchField.stringValue = name
        runSearch(immediately: true)
    }

    @objc func openDesignerPage(_ item: NSMenuItem) {
        // Re-check: only public https pages, opened in the browser.
        guard let url = item.representedObject as? URL, isSafeRemoteURL(url) else { return }
        NSWorkspace.shared.open(url)
    }

    @objc func revealFile(_ item: NSMenuItem) {
        guard let url = item.representedObject as? URL else { return }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    @objc func doubleClicked(_ gesture: NSClickGestureRecognizer) {
        let point = gesture.location(in: collectionView)
        guard let path = collectionView.indexPathForItem(at: point) else { return }
        collectionView.selectionIndexPaths = [path]
        applySelected()
    }

    // MARK: Actions

    @objc func applySelected() {
        guard let path = collectionView.selectionIndexPaths.first,
              path.item < candidates(in: path.section).count else { return }
        let candidate = candidates(in: path.section)[path.item]
        applyButton.isEnabled = false
        Task { @MainActor in
            do {
                switch candidate.source {
                case .local(let url):
                    guard let image = safeImage(at: url) else { throw AppError("“\(url.lastPathComponent)” isn’t a usable image.") }
                    try self.apply(image)
                case .remote(let icns, _):
                    self.setStatus("Downloading “\(candidate.name)”…", busy: true)
                    let (data, status) = try await fetch(URLRequest(url: icns), maxBytes: Limits.iconBytes)
                    guard (200..<300).contains(status) else { throw AppError("Couldn’t download that icon (HTTP \(status)).") }
                    guard let kind = imageKind(of: data), let image = safeImage(from: data) else {
                        throw AppError("That download wasn’t a valid icon, so it was discarded.")
                    }
                    _ = try saveToLibrary(data, name: candidate.name, kind: kind)
                    try self.apply(image)
                case .customEmoji(let emoji):
                    guard let png = folderImage(withEmoji: emoji, colour: self.colour, side: 1024)?.representation(using: .png, properties: [:]),
                          let image = safeImage(from: png) else { throw AppError("Couldn’t draw that emoji on a folder.") }
                    _ = try saveToLibrary(png, name: "Folder \(candidate.name)", kind: .png)
                    try self.apply(image)
                case .decoration(let decoration):
                    let failures = decorate(self.folders, with: decoration, colour: nil) + self.applyTagChanges()
                    guard failures.isEmpty else { throw AppError("Couldn’t set the icon on: \(failures.joined(separator: ", "))") }
                    NSApp.terminate(nil)
                }
            } catch {
                self.setStatus(error.localizedDescription, busy: false)
                self.updateApplyButton()
            }
        }
    }

    func apply(_ image: NSImage) throws {
        var failures = setIcon(image, on: folders)
        // The tag goes on whatever the icon is; an image icon keeps its own look.
        failures += applyTagChanges()
        guard failures.isEmpty else { throw AppError("Couldn’t set the icon on: \(failures.joined(separator: ", "))") }
        NSApp.terminate(nil)
    }

    @objc func chooseFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.directoryURL = iconsDir
        panel.beginSheetModal(for: window) { response in
            guard response == .OK, let url = panel.url else { return }
            guard let image = safeImage(at: url) else {
                self.setStatus("“\(url.lastPathComponent)” isn’t a usable image.", busy: false); return
            }
            do { try self.apply(image) } catch { self.setStatus(error.localizedDescription, busy: false) }
        }
    }

    @objc func removeIcon() {
        let failures = setIcon(nil, on: folders)
        if failures.isEmpty { NSApp.terminate(nil) }
        else { setStatus("Couldn’t remove the icon from: \(failures.joined(separator: ", "))", busy: false) }
    }

    // MARK: Settings menu

    @objc func showSettings(_ sender: NSButton) {
        let menu = NSMenu()
        let key = menu.addItem(withTitle: "macOSicons API Key…", action: #selector(editAPIKey), keyEquivalent: "")
        key.target = self
        key.image = symbol("key", size: 13)
        menu.addItem(.separator())
        let header = menu.addItem(withTitle: "Icon library: \(iconsDir.lastPathComponent)", action: nil, keyEquivalent: "")
        header.isEnabled = false
        header.toolTip = iconsDir.path
        let change = menu.addItem(withTitle: "Choose Icon Library Folder…", action: #selector(chooseLibraryFolder), keyEquivalent: "")
        change.target = self
        change.image = symbol("folder", size: 13)
        if isCustomLibrary {
            let reset = menu.addItem(withTitle: "Use iCloud Drive/Mac Icons", action: #selector(resetLibraryFolder), keyEquivalent: "")
            reset.target = self
            reset.image = symbol("icloud", size: 13)
        }
        let show = menu.addItem(withTitle: "Show Icon Library in Finder", action: #selector(showLibrary), keyEquivalent: "")
        show.target = self
        show.image = symbol("magnifyingglass", size: 13)
        menu.addItem(.separator())
        let about = menu.addItem(withTitle: "About Set Folder Icon", action: #selector(showAbout), keyEquivalent: "")
        about.target = self
        about.image = symbol("info.circle", size: 13)
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.height + 4), in: sender)
    }

    @objc func showAbout() { showAboutPanel() }

    @objc func chooseLibraryFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        // Open one level up, with the current library selected, rather than inside it (which only
        // shows a list of greyed-out icon files).
        panel.directoryURL = iconsDir.deletingLastPathComponent()
        panel.nameFieldStringValue = iconsDir.lastPathComponent
        panel.prompt = "Use as Library"
        panel.message = "Icon library folder"
        panel.beginSheetModal(for: window) { response in
            guard response == .OK, let url = panel.url else { return }
            guard let folder = validFolders([url.path]).first else {
                self.setStatus("That folder can’t be used for icons (system locations and app bundles aren’t allowed).", busy: false)
                return
            }
            UserDefaults.standard.set(folder.path, forKey: "libraryPath")
            self.libraryChanged()
        }
    }

    @objc func resetLibraryFolder() {
        UserDefaults.standard.removeObject(forKey: "libraryPath")
        libraryChanged()
    }

    @objc func showLibrary() {
        try? FileManager.default.createDirectory(at: iconsDir, withIntermediateDirectories: true)
        NSWorkspace.shared.activateFileViewerSelecting([iconsDir])
    }

    func libraryChanged() {
        libraryPicks = []
        libraryPicksQuery = nil   // picks were for the old folder
        runSearch(immediately: true)
        setStatus("Icon library: \(iconsDir.path.replacingOccurrences(of: NSHomeDirectory(), with: "~"))", busy: false)
    }

    @objc func editAPIKey() {
        let alert = NSAlert()
        alert.messageText = "macOSicons API Key"
        alert.informativeText = "Create an account at macosicons.com and request a key in your account settings. "
            + "It’s stored in your login Keychain and only ever sent to api.macosicons.com."
        alert.icon = symbol("key.fill", size: 32)
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 24))
        field.placeholderString = cachedKey??.isEmpty == false ? "Paste a new key to replace the saved one" : "Paste your API key"
        alert.accessoryView = field
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Remove Saved Key")
        alert.window.initialFirstResponder = field
        alert.beginSheetModal(for: window) { response in
            if response == .alertThirdButtonReturn {
                APIKey.save("")
                self.cachedKey = .some(nil)
                self.keyTask = nil
                self.runSearch(immediately: true)
                return
            }
            guard response == .alertFirstButtonReturn else { return }
            let key = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if !key.isEmpty, APIKey.save(key) {
                self.cachedKey = .some(key)
                self.keyTask = nil
                self.runSearch(immediately: true)
            } else {
                self.setStatus("That doesn’t look like a valid API key – nothing was saved.", busy: false)
            }
        }
    }

    @objc func cancel() { NSApp.terminate(nil) }
    func windowWillClose(_ notification: Notification) { NSApp.terminate(nil) }
}

// MARK: - App

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var picker: PickerController?
    let initialFolders: [URL]

    init(folders: [URL]) { initialFolders = folders }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.mainMenu = makeMenu()
        DecorationPreviews.removeStale()
        let addedQuickAction = installQuickActionIfNeeded()
        var folders = initialFolders
        if folders.isEmpty {
            NSApp.activate(ignoringOtherApps: true)
            let panel = NSOpenPanel()
            panel.canChooseFiles = false
            panel.canChooseDirectories = true
            panel.allowsMultipleSelection = true
            panel.prompt = "Choose"
            panel.message = addedQuickAction
                ? "Set Folder Icon is ready: right-click any folder in Finder and choose Quick Actions → Set Folder Icon…  Or choose folders here."
                : "Choose the folders to change the icon of"
            guard panel.runModal() == .OK else { NSApp.terminate(nil); return }
            folders = validFolders(panel.urls.map(\.path))
            guard !folders.isEmpty else { NSApp.terminate(nil); return }
        }
        picker = PickerController(folders: folders)
        picker?.show()
    }

    func applicationWillTerminate(_ notification: Notification) { DecorationPreviews.cleanUp() }
    @objc func showAbout() { showAboutPanel() }

    func makeMenu() -> NSMenu {
        let main = NSMenu()
        let appItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "About Set Folder Icon", action: #selector(showAbout), keyEquivalent: "").target = self
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Quit Set Folder Icon", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        main.addItem(appItem)
        let editItem = NSMenuItem()
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(.separator())
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit
        main.addItem(editItem)
        return main
    }
}

// MARK: - Entry point

// Ignore the "-psn_…" argument older launch paths may add.
let args = Array(CommandLine.arguments.dropFirst().filter { !$0.hasPrefix("-psn_") })

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8)); exit(1)
}

switch args.first {
case "--apply":
    guard args.count >= 3 else { fail("Usage: --apply <image> <folder>...") }
    guard let image = safeImage(at: URL(fileURLWithPath: args[1])) else { fail("Can’t use image \(args[1])") }
    let folders = validFolders(Array(args.dropFirst(2)))
    guard !folders.isEmpty else { fail("No valid folders given.") }
    exit(setIcon(image, on: folders).isEmpty ? 0 : 1)
case "--remove":
    let folders = validFolders(Array(args.dropFirst()))
    guard !folders.isEmpty else { fail("No valid folders given.") }
    exit(setIcon(nil, on: folders).isEmpty ? 0 : 1)
case "--symbol", "--emoji":
    // --symbol car.fill [--colour red] <folder>...   or   --emoji 🍕 [--colour red] <folder>...
    guard args.count >= 3 else { fail("Usage: \(args[0]) <\(args[0] == "--symbol" ? "SF Symbol name" : "emoji")> [--colour <colour>] <folder>...") }
    guard let decoration = args[0] == "--symbol" ? FolderDecoration(symbol: args[1]) : FolderDecoration(emoji: args[1]) else {
        fail(args[0] == "--symbol" ? "“\(args[1])” isn’t an SF Symbol on this Mac." : "“\(args[1])” isn’t a single emoji.")
    }
    var rest = Array(args.dropFirst(2))
    var colour: FolderColour?
    if rest.first == "--colour" || rest.first == "--color" {
        guard rest.count >= 2, let c = FolderColour(name: rest[1]) else {
            fail("Colours: " + FolderColour.allCases.map { $0.name.lowercased() }.joined(separator: ", "))
        }
        colour = c == .none ? nil : c
        rest.removeFirst(2)
    }
    let folders = validFolders(rest)
    guard !folders.isEmpty else { fail("No valid folders given.") }
    exit(decorate(folders, with: decoration, colour: colour).isEmpty ? 0 : 1)
case "--suggest":
    guard (2...3).contains(args.count) else { fail("Usage: --suggest <folder> [search]") }
    let folder = URL(fileURLWithPath: args[1])
    Task {
        let terms = await suggestSearchTerms(for: folder)
        print(terms.isEmpty ? "(no suggestions – Apple Intelligence unavailable?)" : terms.joined(separator: ", "))
        let decorations = await suggestDecorations(for: folder, searchedFor: args.count > 2 ? args[2] : nil)
        print("Symbols: " + decorations.filter { $0.kind == .sym }.map(\.value).joined(separator: ", "))
        print("Emoji: " + decorations.filter { $0.kind == .emoji }.map(\.value).joined(separator: " "))
        exit(0)
    }
    dispatchMain()
default:
    break
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    let delegate = AppDelegate(folders: validFolders(args))
    app.delegate = delegate
    app.setActivationPolicy(.regular)
    app.run()
}

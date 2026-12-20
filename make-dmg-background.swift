// Draws the DMG window's background (640 × 400 points) at the given scale.
//   swift make-dmg-background.swift out.png 2
// The app sits at (160, 175) and Applications at (480, 175), measured from the top left, as in make-dmg.sh.
import AppKit

let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "background.png"
let scale = CommandLine.arguments.count > 2 ? CGFloat(Double(CommandLine.arguments[2]) ?? 1) : 1
let W: CGFloat = 640, H: CGFloat = 400
let px = (Int(W * scale), Int(H * scale))

let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px.0, pixelsHigh: px.1, bitsPerSample: 8, samplesPerPixel: 4,
                           hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
rep.size = NSSize(width: W, height: H)
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

/// Finder's coordinates (y down from the top) to AppKit's (y up).
func top(_ y: CGFloat) -> CGFloat { H - y }

// The app icon's blue, a little deeper so Finder's labels read in both light and dark mode.
let light = NSColor(srgbRed: 0.33, green: 0.62, blue: 0.98, alpha: 1)
let dark = NSColor(srgbRed: 0.10, green: 0.33, blue: 0.80, alpha: 1)
NSGradient(starting: light, ending: dark)!.draw(in: NSRect(x: 0, y: 0, width: W, height: H), angle: -60)

// A soft glow behind the two icons.
for x: CGFloat in [160, 480] {
    let glow = NSGradient(colors: [NSColor.white.withAlphaComponent(0.20), NSColor.white.withAlphaComponent(0)])!
    glow.draw(fromCenter: NSPoint(x: x, y: top(175)), radius: 0, toCenter: NSPoint(x: x, y: top(175)), radius: 110, options: [])
}

func symbol(_ name: String, _ size: CGFloat, _ colour: NSColor, _ weight: NSFont.Weight = .regular) -> NSImage? {
    let config = NSImage.SymbolConfiguration(pointSize: size * scale, weight: weight).applying(.init(paletteColors: [colour]))
    guard let img = NSImage(systemSymbolName: name, accessibilityDescription: nil)?.withSymbolConfiguration(config) else { return nil }
    img.size = NSSize(width: img.size.width / scale, height: img.size.height / scale)   // drawn at full resolution
    return img
}
func draw(_ img: NSImage, centre: NSPoint, angle: CGFloat = 0) {
    NSGraphicsContext.saveGraphicsState()
    let t = NSAffineTransform()
    t.translateX(by: centre.x, yBy: centre.y); t.rotate(byDegrees: angle); t.concat()
    img.draw(in: NSRect(x: -img.size.width / 2, y: -img.size.height / 2, width: img.size.width, height: img.size.height))
    NSGraphicsContext.restoreGraphicsState()
}

// A scatter of faint folders, each with its own symbol: what the app does, as wallpaper.
// Fixed positions (not random), kept away from the icons, labels and text.
let scatter: [(CGFloat, CGFloat, CGFloat, String)] = [
    (36, 40, -14, "star.fill"), (604, 44, 12, "music.note"), (98, 112, 9, "heart.fill"), (560, 118, -10, "camera.fill"),
    (30, 214, 13, "leaf.fill"), (612, 226, -16, "gamecontroller.fill"), (60, 318, -8, "book.fill"), (585, 322, 11, "pawprint.fill"),
    (320, 96, 6, "sparkles"), (250, 300, -12, "photo.fill"), (392, 296, 10, "fork.knife"), (612, 384, -6, "airplane"),
    (28, 386, 8, "briefcase.fill"), (155, 30, 10, "house.fill"), (488, 28, -9, "graduationcap.fill"),
]
for (x, y, angle, glyph) in scatter {
    let alpha: CGFloat = 0.16
    if let folder = symbol("folder.fill", 34, NSColor.white.withAlphaComponent(alpha)) { draw(folder, centre: NSPoint(x: x, y: top(y)), angle: angle) }
    if let mark = symbol(glyph, 12, NSColor.white.withAlphaComponent(alpha * 1.6), .semibold) {
        draw(mark, centre: NSPoint(x: x, y: top(y) - 2), angle: angle)
    }
}

// Title.
func text(_ s: String, size: CGFloat, weight: NSFont.Weight, alpha: CGFloat, y: CGFloat, rounded: Bool = false) {
    var font = NSFont.systemFont(ofSize: size, weight: weight)
    if rounded, let d = font.fontDescriptor.withDesign(.rounded), let f = NSFont(descriptor: d, size: size) { font = f }
    let shadow = NSShadow()
    shadow.shadowColor = NSColor.black.withAlphaComponent(0.18); shadow.shadowOffset = NSSize(width: 0, height: -1); shadow.shadowBlurRadius = 3
    let para = NSMutableParagraphStyle(); para.alignment = .center
    let a = NSAttributedString(string: s, attributes: [.font: font, .foregroundColor: NSColor.white.withAlphaComponent(alpha),
                                                       .paragraphStyle: para, .shadow: shadow])
    let h = a.size().height
    a.draw(in: NSRect(x: 0, y: top(y) - h / 2, width: W, height: h))
}
text("Set Folder Icon", size: 26, weight: .bold, alpha: 1, y: 48, rounded: true)
text("Drag the app into Applications", size: 13, weight: .medium, alpha: 0.85, y: 76)

// The arrow: a gentle arc from the app to Applications, with a sparkle trail.
let arc = NSBezierPath()
arc.move(to: NSPoint(x: 238, y: top(172)))
arc.curve(to: NSPoint(x: 396, y: top(172)), controlPoint1: NSPoint(x: 280, y: top(132)), controlPoint2: NSPoint(x: 354, y: top(132)))
arc.lineWidth = 4.5
arc.lineCapStyle = .round
arc.setLineDash([0.1, 11], count: 2, phase: 0)   // a row of dots
NSColor.white.withAlphaComponent(0.92).setStroke()
arc.stroke()
// Arrowhead: a chevron just past the last dot, pointing along the curve's final direction.
let end = NSPoint(x: 396, y: top(172)), before = NSPoint(x: 354, y: top(132))
let len = hypot(end.x - before.x, end.y - before.y)
let dir = NSPoint(x: (end.x - before.x) / len, y: (end.y - before.y) / len)
let tip = NSPoint(x: end.x + dir.x * 12, y: end.y + dir.y * 12)
func wing(_ degrees: CGFloat) -> NSPoint {   // 14 pt back from the tip, turned either side of the direction
    let a = degrees * .pi / 180
    let back = NSPoint(x: -dir.x, y: -dir.y)
    return NSPoint(x: tip.x + 14 * (back.x * cos(a) - back.y * sin(a)), y: tip.y + 14 * (back.x * sin(a) + back.y * cos(a)))
}
let head = NSBezierPath()
head.move(to: wing(38)); head.line(to: tip); head.line(to: wing(-38))
head.lineWidth = 4.5; head.lineCapStyle = .round; head.lineJoinStyle = .round
head.stroke()
if let s = symbol("sparkles", 20, NSColor.white, .bold) { draw(s, centre: NSPoint(x: 320, y: top(122))) }

// Bottom card: what to do next.
let card = NSRect(x: 70, y: top(372), width: 500, height: 62)
NSColor.white.withAlphaComponent(0.14).setFill()
NSBezierPath(roundedRect: card, xRadius: 16, yRadius: 16).fill()
NSColor.white.withAlphaComponent(0.22).setStroke()
let border = NSBezierPath(roundedRect: card.insetBy(dx: 0.5, dy: 0.5), xRadius: 16, yRadius: 16); border.lineWidth = 1; border.stroke()
text("Then right-click any folder  →  Quick Actions  →  Set Folder Icon…", size: 13, weight: .semibold, alpha: 1, y: 330)
text("If macOS won’t open it the first time: System Settings → Privacy & Security → Open Anyway", size: 10.5, weight: .regular, alpha: 0.78, y: 352)

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: out))

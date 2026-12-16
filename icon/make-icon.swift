// Draws the app icon (a white folder with sparkles on a blue tile) and writes icon/AppIcon.icns.
// Run from the repo folder:  swift icon/make-icon.swift  (writes the .icns directly; iconutil isn't needed)
import AppKit

func render(_ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: px, height: px)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let k = CGFloat(px) / 1024   // designed on Apple's 1024 grid: an 824 tile, 100 in from each edge
    // Everything is drawn at its real pixel size (no scaling transform), so symbols stay sharp.

    let tile = NSRect(x: 100 * k, y: 100 * k, width: 824 * k, height: 824 * k)
    let shape = NSBezierPath(roundedRect: tile, xRadius: 185 * k, yRadius: 185 * k)
    let top = NSColor(srgbRed: 0.40, green: 0.72, blue: 1.0, alpha: 1)
    let bottom = NSColor(srgbRed: 0.10, green: 0.42, blue: 0.92, alpha: 1)
    let shadow = NSShadow()
    shadow.shadowColor = .black.withAlphaComponent(0.3)
    shadow.shadowOffset = NSSize(width: 0, height: -12 * k)
    shadow.shadowBlurRadius = 28 * k
    NSGraphicsContext.saveGraphicsState(); shadow.set(); bottom.setFill(); shape.fill(); NSGraphicsContext.restoreGraphicsState()
    NSGradient(starting: top, ending: bottom)!.draw(in: shape, angle: -90)

    func symbol(_ name: String, _ size: CGFloat, _ colour: NSColor, _ weight: NSFont.Weight, centre: NSPoint) {
        let config = NSImage.SymbolConfiguration(pointSize: size * k, weight: weight).applying(.init(paletteColors: [colour]))
        let img = NSImage(systemSymbolName: name, accessibilityDescription: nil)!.withSymbolConfiguration(config)!
        let c = NSPoint(x: centre.x * k, y: centre.y * k)
        img.draw(in: NSRect(x: c.x - img.size.width / 2, y: c.y - img.size.height / 2, width: img.size.width, height: img.size.height))
    }
    symbol("folder.fill", 420, .white, .regular, centre: NSPoint(x: 512, y: 500))
    symbol("sparkles", 160, bottom, .bold, centre: NSPoint(x: 512, y: 472))
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

// An .icns file is a header followed by PNG chunks, each tagged with its size.
let chunks: [(String, Int)] = [("icp4", 16), ("icp5", 32), ("ic11", 32), ("ic12", 64), ("ic07", 128),
                               ("ic13", 256), ("ic08", 256), ("ic14", 512), ("ic09", 512), ("ic10", 1024)]
func bigEndian(_ n: Int) -> Data { withUnsafeBytes(of: UInt32(n).bigEndian) { Data($0) } }
var body = Data()
for (type, px) in chunks {
    let png = render(px)
    body += Data(type.utf8) + bigEndian(png.count + 8) + png
}
let icns = Data("icns".utf8) + bigEndian(body.count + 8) + body
let out = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon/AppIcon.icns")
try icns.write(to: out)
print("Wrote \(out.path)")

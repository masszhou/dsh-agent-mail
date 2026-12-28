// Original vector artwork. Coordinates are in a 1024-point, top-left canvas.
import AppKit
import ImageIO
import UniformTypeIdentifiers

private func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
    CGPoint(x: x, y: y)
}

private func ink(_ rgb: Int, _ alpha: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: CGFloat(rgb >> 16) / 255,
            green: CGFloat((rgb >> 8) & 255) / 255,
            blue: CGFloat(rgb & 255) / 255, alpha: alpha)
}

private func shade(_ path: NSBezierPath, _ colors: [NSColor], _ from: CGPoint, _ to: CGPoint) {
    NSGraphicsContext.saveGraphicsState()
    path.addClip()
    NSGradient(colors: colors)!.draw(from: from, to: to,
                                     options: [.drawsBeforeStartingLocation, .drawsAfterEndingLocation])
    NSGraphicsContext.restoreGraphicsState()
}

private func polygon(_ points: CGPoint...) -> NSBezierPath {
    let path = NSBezierPath()
    path.move(to: points[0])
    for p in points.dropFirst() { path.line(to: p) }
    path.close()
    return path
}

private func tile() -> NSBezierPath {
    // Two curves per corner keep the highlight flowing into the straight edges.
    let t = NSBezierPath()
    t.move(to: point(385, 100))
    for side in 0..<4 {
        let rotate = CGAffineTransform(translationX: 512, y: 512)
            .rotated(by: CGFloat(side) * .pi / 2)
            .translatedBy(x: -512, y: -512)
        func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { point(x, y).applying(rotate) }
        t.line(to: p(639, 100))
        t.curve(to: p(863, 161), controlPoint1: p(752, 100), controlPoint2: p(809, 107))
        t.curve(to: p(924, 385), controlPoint1: p(917, 215), controlPoint2: p(924, 272))
    }
    t.close()
    return t
}

private func artwork(_ cg: CGContext, scale: CGFloat, small: Bool) {
    func shadow(_ path: NSBezierPath, _ y: CGFloat, _ blur: CGFloat, _ color: NSColor) {
        cg.saveGState()
        cg.setShadow(offset: CGSize(width: 0, height: -y * scale),
                     blur: blur * scale, color: color.cgColor)
        ink(0x1589b2).setFill()
        path.fill()
        cg.restoreGState()
    }

    let back = tile()
    shadow(back, 16, 25, ink(0x032b4f, 0.26))
    shadow(back, 3, 5, ink(0x032b4f, 0.14))
    shade(back, [ink(0x72eee7), ink(0x1ac5ce), ink(0x0789b7), ink(0x074b9c)],
          point(286, 86), point(704, 937))

    cg.saveGState()
    back.addClip()
    NSGradient(colors: [ink(0xcaffff, 0.33), ink(0xcaffff, 0)])!
        .draw(fromCenter: point(312, 44), radius: 0, toCenter: point(312, 44), radius: 456,
              options: .drawsAfterEndingLocation)
    if !small {
        ink(0xe8ffff, 0.38).setStroke()
        back.lineWidth = 6
        back.stroke()
    }

    if small {
        cg.translateBy(x: 512, y: 512)
        cg.scaleBy(x: 1.09, y: 1.09)
        cg.translateBy(x: -512, y: -512)
    }

    let paper = NSBezierPath()
    paper.move(to: point(239, 441))
    paper.line(to: point(749, 242))
    paper.curve(to: point(781, 270), controlPoint1: point(773, 232), controlPoint2: point(788, 246))
    paper.line(to: point(668, 737))
    paper.curve(to: point(627, 752), controlPoint1: point(663, 759), controlPoint2: point(647, 767))
    paper.line(to: point(518, 666))
    paper.line(to: point(440, 734))
    paper.curve(to: point(409, 721), controlPoint1: point(426, 746), controlPoint2: point(412, 740))
    paper.line(to: point(383, 539))
    paper.line(to: point(239, 483))
    paper.curve(to: point(239, 441), controlPoint1: point(216, 474), controlPoint2: point(216, 450))
    paper.close()
    shadow(paper, 36, 44, ink(0x002962, 0.30))
    shadow(paper, 7, 11, ink(0x064884, 0.20))

    paper.addClip()
    shade(paper, [ink(0xffffff), ink(0xe6fcff)], point(420, 329), point(464, 546))

    let crease = point(709, 303)
    let fold = point(460, 564)
    // Rear tab, recessed fold and forward wing meet along the same diagonal.
    shade(polygon(point(383, 539), crease, point(565, 710), point(400, 769)),
          [ink(0x167bb1), ink(0x97e9f8)], point(492, 626), point(435, 743))
    shade(polygon(point(383, 539), crease, fold, point(415, 752)),
          [ink(0x5ab6e8), ink(0xb1f1fc)], point(387, 523), point(470, 590))
    shade(polygon(crease, point(794, 225), point(802, 777), point(581, 777), fold),
          [ink(0xffffff), ink(0xe7fbff), ink(0xaddff5)], point(483, 517), point(709, 707))
    cg.restoreGState()
}

private func render(_ pixels: Int, small: Bool) -> CGImage {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
                                  bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                                  isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0,
                                  bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    defer { NSGraphicsContext.restoreGraphicsState() }
    let context = NSGraphicsContext(bitmapImageRep: bitmap)!
    NSGraphicsContext.current = context
    let cg = context.cgContext
    let scale = CGFloat(pixels) / 1024
    cg.translateBy(x: 0, y: CGFloat(pixels))
    cg.scaleBy(x: scale, y: -scale)
    artwork(cg, scale: scale, small: small)
    return bitmap.cgImage!
}

guard CommandLine.arguments.count == 2 else {
    fputs("Expected a destination .icns path.\n", stderr)
    exit(2)
}
let output = URL(fileURLWithPath: CommandLine.arguments[1])
let sizes = [16, 32, 128, 256, 512]
guard let destination = CGImageDestinationCreateWithURL(
    output as CFURL, UTType.icns.identifier as CFString, sizes.count * 2, nil
) else {
    fputs("Unable to create the icon.\n", stderr)
    exit(1)
}
for size in sizes {
    for factor in [1, 2] {
        let dpi = factor * 72
        let properties = [kCGImagePropertyDPIWidth: dpi, kCGImagePropertyDPIHeight: dpi]
        CGImageDestinationAddImage(destination, render(size * factor, small: size <= 32),
                                   properties as CFDictionary)
    }
}
guard CGImageDestinationFinalize(destination) else {
    fputs("Unable to write the icon.\n", stderr)
    exit(1)
}

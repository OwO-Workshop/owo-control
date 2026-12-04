// Generates OwO Control.app's deterministic procedural AppIcon.iconset using
// canonical .owo-spec/tokens/tokens.json colors (#101113 Anodized Black squircle,
// #C8A86B Satin Brass hairline & indicator ticks, and twin OwO control dials).
// Usage: swift src/Icon.swift <out-dir>
import AppKit

let anodizedBlack = CGColor(srgbRed: 16.0 / 255.0, green: 17.0 / 255.0, blue: 19.0 / 255.0, alpha: 1) // #101113
let milledPanel = CGColor(srgbRed: 23.0 / 255.0, green: 25.0 / 255.0, blue: 29.0 / 255.0, alpha: 1) // #17191D
let recessedWell = CGColor(srgbRed: 18.0 / 255.0, green: 20.0 / 255.0, blue: 23.0 / 255.0, alpha: 1) // #121417
let satinBrass = CGColor(srgbRed: 200.0 / 255.0, green: 168.0 / 255.0, blue: 107.0 / 255.0, alpha: 1) // #C8A86B
let brassHighlight = CGColor(srgbRed: 222.0 / 255.0, green: 192.0 / 255.0, blue: 132.0 / 255.0, alpha: 1) // #DEC084
let warmInk = CGColor(srgbRed: 236.0 / 255.0, green: 234.0 / 255.0, blue: 228.0 / 255.0, alpha: 1) // #ECEAE4
let hairline = CGColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.14)

enum IconError: Error, CustomStringConvertible {
    case colorSpaceUnavailable
    case contextCreationFailed(Int, Int)
    case imageEncodingFailed

    var description: String {
        switch self {
        case .colorSpaceUnavailable: return "failed to allocate sRGB color space"
        case .contextCreationFailed(let w, let h): return "failed to create \(w)x\(h) CGContext"
        case .imageEncodingFailed: return "failed to encode PNG image"
        }
    }
}

func squircle(_ half: CGFloat, n: CGFloat = 5) -> CGPath {
    let path = CGMutablePath()
    for i in 0..<360 {
        let t = CGFloat(i) * .pi / 180.0
        let c = cos(t)
        let s = sin(t)
        let pt = CGPoint(
            x: half * copysign(pow(abs(c), 2.0 / n), c),
            y: half * copysign(pow(abs(s), 2.0 / n), s)
        )
        if i == 0 {
            path.move(to: pt)
        } else {
            path.addLine(to: pt)
        }
    }
    path.closeSubpath()
    return path
}

func makeContext(size: Int) throws -> CGContext {
    guard let space = CGColorSpace(name: CGColorSpace.sRGB) else {
        throw IconError.colorSpaceUnavailable
    }
    guard let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: space,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        throw IconError.contextCreationFailed(size, size)
    }
    return ctx
}

func drawDial(ctx: CGContext, cx: CGFloat, cy: CGFloat, radius: CGFloat, pointerAngleRad: CGFloat, simplified: Bool) {
    // Outer recessed bezel
    ctx.setFillColor(recessedWell)
    ctx.fillEllipse(in: CGRect(x: cx - radius, y: cy - radius, width: radius * 2, height: radius * 2))

    // Satin Brass rim
    ctx.setStrokeColor(satinBrass)
    ctx.setLineWidth(simplified ? 26 : 16)
    ctx.strokeEllipse(in: CGRect(x: cx - radius, y: cy - radius, width: radius * 2, height: radius * 2))

    // Inner machined cap
    let capR = radius * 0.66
    ctx.setFillColor(milledPanel)
    ctx.fillEllipse(in: CGRect(x: cx - capR, y: cy - capR, width: capR * 2, height: capR * 2))

    if !simplified {
        ctx.setStrokeColor(hairline)
        ctx.setLineWidth(6)
        ctx.strokeEllipse(in: CGRect(x: cx - capR, y: cy - capR, width: capR * 2, height: capR * 2))
    }

    // Indicator pointer notch in Brass Highlight
    let pStart = radius * 0.24
    let pEnd = radius * 0.62
    ctx.move(to: CGPoint(x: cx + cos(pointerAngleRad) * pStart, y: cy + sin(pointerAngleRad) * pStart))
    ctx.addLine(to: CGPoint(x: cx + cos(pointerAngleRad) * pEnd, y: cy + sin(pointerAngleRad) * pEnd))
    ctx.setStrokeColor(brassHighlight)
    ctx.setLineWidth(simplified ? 24 : 18)
    ctx.setLineCap(.round)
    ctx.strokePath()
}

func renderIcon(size: Int) throws -> Data {
    let ctx = try makeContext(size: size)
    let scale = CGFloat(size) / 1024.0
    let simplified = size <= 32
    ctx.scaleBy(x: scale, y: scale)
    ctx.translateBy(x: 512, y: 512)

    let bodyHalf: CGFloat = size > 32 ? 412 : (412 * scale).rounded(.up) / scale
    let bodyPath = squircle(bodyHalf)

    // Anodized Black squircle body with subtle macOS shadow
    ctx.saveGState()
    if !simplified {
        ctx.setShadow(
            offset: CGSize(width: 0, height: -10 * scale),
            blur: 20 * scale,
            color: CGColor(gray: 0, alpha: 0.36)
        )
    }
    ctx.addPath(bodyPath)
    ctx.setFillColor(anodizedBlack)
    ctx.fillPath()
    ctx.restoreGState()

    // Satin Brass bottom hairline skirt clipped cleanly to squircle interior
    ctx.saveGState()
    ctx.addPath(bodyPath)
    ctx.clip()
    let brassHeight: CGFloat = simplified ? 52 : 28
    ctx.setFillColor(satinBrass)
    ctx.fill(CGRect(x: -bodyHalf, y: -bodyHalf, width: bodyHalf * 2, height: brassHeight))
    ctx.restoreGState()

    // Subtle machined hairline border inside squircle
    if !simplified {
        ctx.addPath(squircle(bodyHalf - 8))
        ctx.setStrokeColor(hairline)
        ctx.setLineWidth(5)
        ctx.strokePath()
    }

    // Twin OwO rotary control dials (the two 'O' eyes)
    let dialRadius: CGFloat = simplified ? 126 : 118
    let dialX: CGFloat = simplified ? 174 : 176
    let dialY: CGFloat = 68
    drawDial(ctx: ctx, cx: -dialX, cy: dialY, radius: dialRadius, pointerAngleRad: .pi * 0.72, simplified: simplified)
    drawDial(ctx: ctx, cx: dialX, cy: dialY, radius: dialRadius, pointerAngleRad: .pi * 0.28, simplified: simplified)

    // Precision 'w' control bridge wave beneath the two dials in Warm Ink + Satin Brass slider pips
    let wPath = CGMutablePath()
    let mouthY: CGFloat = -112
    let mRadius: CGFloat = 48
    let mOffset: CGFloat = 46
    wPath.move(to: CGPoint(x: -mOffset - mRadius, y: mouthY))
    wPath.addArc(center: CGPoint(x: -mOffset, y: mouthY), radius: mRadius, startAngle: .pi, endAngle: 0, clockwise: false)
    wPath.addArc(center: CGPoint(x: mOffset, y: mouthY), radius: mRadius, startAngle: .pi, endAngle: 0, clockwise: false)
    ctx.addPath(wPath)
    ctx.setStrokeColor(warmInk)
    ctx.setLineWidth(simplified ? 36 : 24)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.strokePath()

    // Bottom horizontal fader track with brass thumb
    if !simplified {
        let trackY: CGFloat = -248
        let trackHalf: CGFloat = 216
        ctx.move(to: CGPoint(x: -trackHalf, y: trackY))
        ctx.addLine(to: CGPoint(x: trackHalf, y: trackY))
        ctx.setStrokeColor(hairline)
        ctx.setLineWidth(14)
        ctx.setLineCap(.round)
        ctx.strokePath()

        ctx.move(to: CGPoint(x: -trackHalf, y: trackY))
        ctx.addLine(to: CGPoint(x: 42, y: trackY))
        ctx.setStrokeColor(satinBrass)
        ctx.setLineWidth(14)
        ctx.setLineCap(.round)
        ctx.strokePath()

        ctx.setFillColor(brassHighlight)
        ctx.fillEllipse(in: CGRect(x: 42 - 24, y: trackY - 24, width: 48, height: 48))
    }

    guard let cgImage = ctx.makeImage(),
          let png = NSBitmapImageRep(cgImage: cgImage).representation(using: .png, properties: [:]) else {
        throw IconError.imageEncodingFailed
    }
    return png
}

do {
    let args = CommandLine.arguments
    guard args.count > 1 else {
        fputs("usage: swift src/Icon.swift <out-dir>\n", stderr)
        exit(1)
    }
    let outDir = URL(fileURLWithPath: args[1])
    let iconset = outDir.appendingPathComponent("AppIcon.iconset")
    try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
    for pt in [16, 32, 128, 256, 512] {
        try renderIcon(size: pt).write(to: iconset.appendingPathComponent("icon_\(pt)x\(pt).png"))
        try renderIcon(size: pt * 2).write(to: iconset.appendingPathComponent("icon_\(pt)x\(pt)@2x.png"))
    }
    print("wrote \(iconset.path)")
} catch {
    fputs("owo-control icon error: \(error)\n", stderr)
    exit(1)
}

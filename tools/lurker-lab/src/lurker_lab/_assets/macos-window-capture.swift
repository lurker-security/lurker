import CoreGraphics
import CryptoKit
import Darwin
import Foundation
import ScreenCaptureKit

enum CaptureError: Error {
    case windowUnavailable
    case geometry
    case pixels
}

@main
struct WindowCapture {
    static func main() async {
        let arguments = Array(CommandLine.arguments.dropFirst())
        if arguments == ["--preflight"] {
            exit(CGPreflightScreenCaptureAccess() ? 0 : 2)
        }
        guard arguments.count == 3 || (arguments.count == 4 && arguments[2] == "--control"),
              let pid = Int32(arguments[0]), pid > 1,
              let windowID = UInt32(arguments[1]), windowID > 0 else {
            exit(64)
        }
        guard CGPreflightScreenCaptureAccess() else {
            exit(2)
        }
        umask(0o077)
        do {
            try await capture(pid: pid, windowID: windowID, destination: arguments[2],
                              control: arguments.count == 4 ? arguments[3] : nil)
        } catch {
            FileHandle.standardError.write(Data("window capture failed (\(error))\n".utf8))
            exit(1)
        }
    }

    static func capture(pid: Int32, windowID: UInt32, destination: String, control: String?) async throws {
        let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
        let matches = content.windows.filter { window in
            window.windowID == windowID && window.owningApplication?.processID == pid && window.windowLayer == 0
        }
        guard matches.count == 1, let window = matches.first else {
            throw CaptureError.windowUnavailable
        }
        let filter = SCContentFilter(desktopIndependentWindow: window)
        let points = filter.contentRect.size
        let scale = CGFloat(filter.pointPixelScale)
        guard (1...4).contains(scale),
              (100...4096).contains(points.width), (100...4096).contains(points.height),
              (300...4096).contains(points.width * scale), (300...4096).contains(points.height * scale) else {
            throw CaptureError.geometry
        }

        if let control {
            // Never write a frame for input workflows. Restrict the stream itself
            // to the requested control region, excluding the native title bar.
            guard points.width == 1340, (860...940).contains(points.height),
                  let region = regions[control] else { throw CaptureError.geometry }
            let config = SCStreamConfiguration()
            config.sourceRect = region.offsetBy(dx: 0, dy: points.height - 860)
            config.width = Int(region.width)
            config.height = Int(region.height)
            config.showsCursor = false
            config.ignoreShadowsSingleWindow = true
            config.shouldBeOpaque = true
            let image = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
            guard image.width == config.width, image.height == config.height else { throw CaptureError.geometry }
            FileHandle.standardOutput.write(try rgbFrame(image))
            return
        }
        let config = SCStreamConfiguration()
        config.width = Int((points.width * scale).rounded())
        config.height = Int((points.height * scale).rounded())
        config.showsCursor = false
        config.ignoreShadowsSingleWindow = true
        config.shouldBeOpaque = true
        let frame = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
        guard frame.width == config.width, frame.height == config.height else {
            throw CaptureError.geometry
        }
        let pixels = try rgbFrame(frame)
        try pixels.write(to: URL(fileURLWithPath: destination), options: .withoutOverwriting)
        let frameDigest = SHA256.hash(data: pixels).map { String(format: "%02x", $0) }.joined()
        let receipt: [String: Any] = [
            "schema": 1, "pid": pid, "window": windowID,
            "points_width": Int(points.width.rounded()), "points_height": Int(points.height.rounded()),
            "width": frame.width, "height": frame.height, "scale": scale, "sha256": frameDigest,
        ]
        let result = try JSONSerialization.data(withJSONObject: receipt, options: [.sortedKeys])
        FileHandle.standardOutput.write(result)
    }

    // Logical points in the 1340 x 860 light Slint profile. Only the
    // pre-input layout strip and field edges extend past a single control.
    static let regions: [String: CGRect] = [
        "palette": CGRect(x: 1000, y: 10, width: 6, height: 6),
        "layout": CGRect(x: 400, y: 220, width: 4, height: 550),
        "focus": CGRect(x: 385, y: 220, width: 15, height: 550),
        "create": CGRect(x: 1040, y: 780, width: 6, height: 16),
        "confirm": CGRect(x: 1098, y: 695, width: 54, height: 52),
        "manage": CGRect(x: 15, y: 154, width: 3, height: 10),
        "icon": CGRect(x: 412, y: 174, width: 12, height: 18),
        "badge": CGRect(x: 1094, y: 166, width: 8, height: 8),
        "second": CGRect(x: 412, y: 236, width: 12, height: 18),
        "lock": CGRect(x: 1008, y: 234, width: 6, height: 16),
        "background": CGRect(x: 1000, y: 220, width: 6, height: 16),
        "unlock": CGRect(x: 986, y: 798, width: 6, height: 16)
    ]

    static func rgbFrame(_ image: CGImage) throws -> Data {
        let width = image.width
        let height = image.height
        let rowSize = width * 4
        guard let colorSpace = CGColorSpace(name: CGColorSpace.sRGB),
              let bitmap = CGContext(data: nil, width: width, height: height,
                                     bitsPerComponent: 8, bytesPerRow: rowSize,
                                     space: colorSpace,
                                     bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue),
              let raw = bitmap.data else {
            throw CaptureError.pixels
        }
        bitmap.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
        var imageBytes = Data("P6\n\(width) \(height)\n255\n".utf8)
        let bytes = raw.assumingMemoryBound(to: UInt8.self)
        imageBytes.reserveCapacity(imageBytes.count + width * height * 3)
        for pixel in 0..<(width * height) {
            imageBytes.append(bytes.advanced(by: pixel * 4), count: 3)
        }
        return imageBytes
    }
}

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
        guard arguments.count == 3,
              let pid = Int32(arguments[0]), pid > 1,
              let windowID = UInt32(arguments[1]), windowID > 0 else {
            exit(64)
        }
        guard CGPreflightScreenCaptureAccess() else {
            exit(2)
        }
        umask(0o077)
        do {
            try await capture(pid: pid, windowID: windowID, destination: arguments[2])
        } catch {
            FileHandle.standardError.write(Data("window capture failed (\(error))\n".utf8))
            exit(1)
        }
    }

    static func capture(pid: Int32, windowID: UInt32, destination: String) async throws {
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

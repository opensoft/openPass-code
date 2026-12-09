import CoreGraphics
import Darwin
import Foundation

guard let input = CommandLine.arguments.dropFirst().first, let pid = Int(input) else {
    exit(EXIT_FAILURE)
}

for _ in 0..<100 {
    let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID)
        as? [[String: Any]] ?? []
    if windows.contains(where: {
        let bounds = $0[kCGWindowBounds as String] as? [String: Double] ?? [:]
        return $0[kCGWindowOwnerPID as String] as? Int == pid
            && (bounds["Width"] ?? 0) >= 150 && (bounds["Height"] ?? 0) >= 70
    }) {
        exit(EXIT_SUCCESS)
    }
    Thread.sleep(forTimeInterval: 0.1)
}

FileHandle.standardError.write(Data("No visible launch error window appeared.\n".utf8))
exit(EXIT_FAILURE)

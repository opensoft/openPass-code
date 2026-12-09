import AppKit
import CryptoKit
import Darwin
import Foundation

enum LaunchError: LocalizedError {
    case origin, profile, browser

    var errorDescription: String? {
        switch self {
        case .origin:
            return "Use --origin with your canonical HTTPS loopback vault, such as https://127.0.0.1:8443."
        case .profile:
            return "The openPass browser profile must be a private directory owned by the current user."
        case .browser:
            return "Install Google Chrome or Chromium in /Applications to open the vault window."
        }
    }
}

func vaultOrigin(_ arguments: [String]) throws -> URL {
    let scheme = "https"
    let host = "127.0.0.1"
    let address: String
    if arguments.isEmpty {
        address = "\(scheme)://\(host):8443"
    } else {
        guard arguments.count == 2, arguments[0] == "--origin" else { throw LaunchError.origin }
        address = arguments[1]
    }
    guard let components = URLComponents(string: address),
          components.scheme == scheme, components.host == host else { throw LaunchError.origin }
    let port = components.port ?? 443
    guard (1...65_535).contains(port) else { throw LaunchError.origin }
    let authority = "\(scheme)://\(host)" + (port == 443 ? "" : ":\(port)")
    guard address == authority || address == authority + "/",
          let url = URL(string: authority + "/") else { throw LaunchError.origin }
    return url
}

func vaultProfile(for origin: URL) throws -> URL {
    let configuredHome = ProcessInfo.processInfo.environment["HOME"] ?? ""
    let home = configuredHome.hasPrefix("/")
        ? URL(fileURLWithPath: configuredHome, isDirectory: true)
        : FileManager.default.homeDirectoryForCurrentUser
    let digest = SHA256.hash(data: Data(origin.absoluteString.utf8))
        .map { String(format: "%02x", $0) }.joined()
    let profile = home.appendingPathComponent("Library/Application Support/openPass/Desktop/Profiles", isDirectory: true)
        .appendingPathComponent(digest, isDirectory: true)
    var attributes = stat()
    var result = profile.path.withCString { lstat($0, &attributes) }
    if result != 0 && errno == ENOENT {
        try FileManager.default.createDirectory(at: profile, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        result = profile.path.withCString { lstat($0, &attributes) }
    }
    guard result == 0, attributes.st_uid == geteuid(),
          (attributes.st_mode & mode_t(S_IFMT)) == mode_t(S_IFDIR),
          (attributes.st_mode & 0o077) == 0 else { throw LaunchError.profile }
    return profile
}

@MainActor
func showLaunchError(_ message: String) {
    let application = NSApplication.shared
    application.setActivationPolicy(.accessory)
    application.finishLaunching()
    let alert = NSAlert()
    alert.alertStyle = .warning
    alert.messageText = "Could not open openPass"
    alert.informativeText = message
    alert.addButton(withTitle: "OK")
    alert.window.center()
    alert.window.orderFrontRegardless()
    alert.runModal()
}

var arguments = Array(CommandLine.arguments.dropFirst())
let commandLine = arguments.first == "--cli"
if commandLine { arguments.removeFirst() }

do {
    let origin = try vaultOrigin(arguments)
    let browsers = [
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    guard let browser = browsers.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
        throw LaunchError.browser
    }

    let profile = try vaultProfile(for: origin)
    let process = Process()
    process.executableURL = URL(fileURLWithPath: browser)
    process.arguments = ["--user-data-dir=" + profile.path, "--no-first-run", "--app=" + origin.absoluteString]
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
} catch {
    let message = error.localizedDescription
    FileHandle.standardError.write(Data(("openPass Desktop: " + message + "\n").utf8))
    if !commandLine && isatty(STDERR_FILENO) == 0 {
        MainActor.assumeIsolated { showLaunchError(message) }
    }
    exit(EXIT_FAILURE)
}

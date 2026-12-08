import Foundation

enum TransferStore {
    static func read(from url: URL) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: PasswordTransfer.maxFileBytes + 1) ?? Data()
        guard !data.isEmpty, data.count <= PasswordTransfer.maxFileBytes else { throw TransferError.invalid }
        return data
    }

    static func load() throws -> Data { try read(from: location()) }

    static func save(_ data: Data) throws {
        let file = try location()
        var directory = file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
        try data.write(to: file, options: [.atomic, .completeFileProtection])
    }

    static func remove() throws {
        do {
            try FileManager.default.removeItem(at: location())
        } catch let error as CocoaError where error.code == .fileNoSuchFile {
            return
        }
    }

    private static func location() throws -> URL {
        guard let group = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.one.opensoft.openpass.autofill"
        ) else { throw TransferError.invalid }
        return group.appendingPathComponent("PasswordAutoFill", isDirectory: true)
            .appendingPathComponent("login.json", isDirectory: false)
    }
}

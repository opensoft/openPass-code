import CommonCrypto
import CryptoKit
import Foundation

enum TransferError: Error {
    case invalid
    case expired
    case wrongSite
}

struct PasswordSite: Equatable {
    let host: String
    let port: Int

    init(httpsURL value: String, originOnly: Bool = false) throws {
        guard let url = URLComponents(string: value), url.scheme?.lowercased() == "https",
              url.user == nil, url.password == nil, let host = url.encodedHost?.lowercased(),
              Self.validHost(host), (1...65535).contains(url.port ?? 443),
              !originOnly || (url.path.isEmpty && url.query == nil && url.fragment == nil)
        else { throw TransferError.invalid }
        self.host = host
        port = url.port ?? 443
    }

    private static func validHost(_ host: String) -> Bool {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        return host.utf8.count <= 253 && labels.count > 1 && labels.allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
            label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
        }
    }

    func matches(domain: String) -> Bool {
        var components = URLComponents()
        components.scheme = "https"
        components.host = domain
        return port == 443 && host == components.encodedHost?.lowercased()
    }

    var displayName: String { port == 443 ? host : "\(host):\(port)" }
}

struct TransferLogin: Decodable {
    let origin: String
    let username: String
    let password: String
    let issuedAt: Int64
    let expiresAt: Int64
}

enum PasswordTransfer {
    static let maxFileBytes = 16_384
    static let format = "openpass-ios-password-autofill-v1"
    private static let lifetime: Int64 = 3_600_000

    private struct Envelope: Decodable {
        let format: String
        let salt: String
        let iv: String
        let data: String
    }

    static func open(_ file: Data, passphrase: String, now: Date = Date()) throws -> TransferLogin {
        guard file.count <= maxFileBytes, (16...256).contains(passphrase.utf16.count)
        else { throw TransferError.invalid }
        let envelope = try JSONDecoder().decode(Envelope.self, from: file)
        guard envelope.format == format, let salt = base64URL(envelope.salt), salt.count == 16,
              let iv = base64URL(envelope.iv), iv.count == 12,
              let sealed = base64URL(envelope.data), sealed.count > 16
        else { throw TransferError.invalid }

        let box = try AES.GCM.SealedBox(
            nonce: AES.GCM.Nonce(data: iv), ciphertext: sealed.dropLast(16), tag: sealed.suffix(16)
        )
        var cleartext = try AES.GCM.open(
            box, using: deriveKey(passphrase, salt: salt), authenticating: Data(format.utf8)
        )
        defer { cleartext.resetBytes(in: 0..<cleartext.count) }
        let login = try JSONDecoder().decode(TransferLogin.self, from: cleartext)
        let current = Int64(now.timeIntervalSince1970 * 1_000)
        guard login.issuedAt > 0, login.issuedAt <= current,
              login.issuedAt <= Int64.max - lifetime, login.expiresAt == login.issuedAt + lifetime,
              current < login.expiresAt
        else { throw TransferError.expired }
        _ = try PasswordSite(httpsURL: login.origin, originOnly: true)
        guard !login.password.isEmpty else { throw TransferError.invalid }
        return login
    }

    private static func base64URL(_ value: String) -> Data? {
        guard !value.isEmpty, value.utf8.allSatisfy({
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95
        }) else { return nil }
        let base64 = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4))
    }

    private static func deriveKey(_ passphrase: String, salt: Data) throws -> SymmetricKey {
        var password = Data(passphrase.utf8)
        var key = Data(count: 32)
        defer {
            password.resetBytes(in: 0..<password.count)
            key.resetBytes(in: 0..<key.count)
        }
        let size = key.count
        let status = key.withUnsafeMutableBytes { output in
            password.withUnsafeBytes { input in
                salt.withUnsafeBytes { saltBytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        input.bindMemory(to: Int8.self).baseAddress, input.count,
                        saltBytes.bindMemory(to: UInt8.self).baseAddress, saltBytes.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 600_000,
                        output.bindMemory(to: UInt8.self).baseAddress, size
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw TransferError.invalid }
        return SymmetricKey(data: key)
    }
}

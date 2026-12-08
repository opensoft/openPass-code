import Foundation

@main
struct TransferTests {
    static func main() throws {
        let fixture = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let passphrase = "synthetic-transfer-passphrase"
        let login = try PasswordTransfer.open(fixture, passphrase: passphrase)
        precondition(login.username == "demo@example.test" && login.password == "synthetic-login-password")
        let site = try PasswordSite(httpsURL: login.origin, originOnly: true)
        let exactURL = try PasswordSite(httpsURL: "https://Login.Example.Test:8443/sign-in")
        let differentPort = try PasswordSite(httpsURL: "https://login.example.test/sign-in")
        let parentDomain = try PasswordSite(httpsURL: "https://example.test:8443/sign-in")
        precondition(site == exactURL && site != differentPort && site != parentDomain)
        precondition(!site.matches(domain: "login.example.test"))
        precondition(differentPort.matches(domain: "login.example.test"))
        precondition(!differentPort.matches(domain: "example.test"))
        precondition(!differentPort.matches(domain: "login.example.test.attacker.test"))
        precondition((try? PasswordSite(httpsURL: "http://login.example.test")) == nil)
        precondition((try? PasswordSite(httpsURL: "https://login.example.test@other.example.test")) == nil)
        precondition((try? PasswordSite(httpsURL: "https://login.example.test/", originOnly: true)) == nil)
        precondition((try? PasswordTransfer.open(fixture, passphrase: "wrong-transfer-passphrase")) == nil)

        var changed = try JSONDecoder().decode([String: String].self, from: fixture)
        let ciphertext = changed["data"]!
        changed["data"] = (ciphertext.first == "A" ? "B" : "A") + ciphertext.dropFirst()
        let tampered = try JSONEncoder().encode(changed)
        precondition((try? PasswordTransfer.open(tampered, passphrase: passphrase)) == nil)

        let expired = Date(timeIntervalSince1970: Double(login.expiresAt) / 1_000 + 1)
        do {
            _ = try PasswordTransfer.open(fixture, passphrase: passphrase, now: expired)
            preconditionFailure("An expired copy decoded")
        } catch TransferError.expired {}
    }
}

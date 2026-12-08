import Foundation

@main
struct TransferTests {
    static func main() throws {
        let fixture = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let passphrase = "synthetic-transfer-passphrase"
        let login = try PasswordTransfer.open(fixture, passphrase: passphrase)
        precondition(login.username == "demo@example.test" && login.password == "synthetic-login-password")
        let site = try PasswordSite(httpsURL: login.origin, originOnly: true)
        precondition(site.host == "xn--bcher-kva.example")
        let exactURL = try PasswordSite(httpsURL: "https://bücher.example:8443/sign-in")
        let asciiURL = try PasswordSite(httpsURL: "https://XN--BCHER-KVA.EXAMPLE:8443/sign-in")
        let defaultPort = try PasswordSite(httpsURL: "https://bücher.example/sign-in")
        let differentSite = try PasswordSite(httpsURL: "https://buecher.example:8443/sign-in")
        precondition(site == exactURL && site == asciiURL && site != defaultPort && site != differentSite)
        precondition(!site.matches(domain: "bücher.example"))
        precondition(defaultPort.matches(domain: "bücher.example"))
        precondition(defaultPort.matches(domain: "XN--BCHER-KVA.EXAMPLE"))
        precondition(!defaultPort.matches(domain: "buecher.example"))
        precondition(!defaultPort.matches(domain: "bücher.example.attacker.test"))
        precondition(!defaultPort.matches(domain: "xn--bcher-kva.example:443"))
        precondition(!defaultPort.matches(domain: "xn--bcher-kva.example/login"))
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

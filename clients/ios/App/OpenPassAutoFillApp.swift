import SwiftUI
import UniformTypeIdentifiers

@main
struct OpenPassAutoFillApp: App {
    var body: some Scene {
        WindowGroup { ImportLoginView() }
    }
}

private struct ImportLoginView: View {
    @Environment(\.scenePhase) private var scenePhase
    @State private var selecting = false
    @State private var pendingFile: Data?
    @State private var passphrase = ""
    @State private var message = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Import a login") {
                    Text("Download an encrypted login from your openPass vault. Importing it replaces the previous copy.")
                    Button("Choose encrypted login") { selecting = true }
                    if pendingFile != nil {
                        SecureField("Transfer passphrase", text: $passphrase)
                            .textContentType(nil)
                        Button("Import login", action: importLogin).disabled(passphrase.isEmpty)
                    }
                }
                Section("Use Password AutoFill") {
                    Text("Enable openPass in iPhone AutoFill settings. When a site asks for a password, select openPass, enter the transfer passphrase, and tap Fill password.")
                    Button("Remove imported login", role: .destructive, action: removeLogin)
                }
                if !message.isEmpty { Text(message) }
            }
            .navigationTitle("openPass AutoFill")
            .fileImporter(isPresented: $selecting, allowedContentTypes: [.json], onCompletion: chooseFile)
            .onChange(of: scenePhase) { _, phase in
                if phase != .active { passphrase = "" }
            }
        }
    }

    private func chooseFile(_ result: Result<URL, any Error>) {
        pendingFile = nil
        passphrase = ""
        message = ""
        do {
            let url = try result.get()
            let allowed = url.startAccessingSecurityScopedResource()
            defer { if allowed { url.stopAccessingSecurityScopedResource() } }
            pendingFile = try TransferStore.read(from: url)
        } catch {
            message = "Could not read this encrypted login file."
        }
    }

    private func importLogin() {
        guard let pendingFile else { return }
        defer { passphrase = "" }
        do {
            let login = try PasswordTransfer.open(pendingFile, passphrase: passphrase)
            try TransferStore.save(pendingFile)
            self.pendingFile = nil
            let site = try PasswordSite(httpsURL: login.origin, originOnly: true)
            message = "Imported one login for \(site.displayName)."
        } catch TransferError.expired {
            self.pendingFile = nil
            message = "This copy expired. Download a new copy from openPass."
        } catch {
            message = "Could not import the login. Check the transfer passphrase and try again."
        }
    }

    private func removeLogin() {
        pendingFile = nil
        passphrase = ""
        do {
            try TransferStore.remove()
            message = "No imported login is stored in openPass AutoFill."
        } catch {
            message = "Could not remove the imported login."
        }
    }
}

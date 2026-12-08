import AuthenticationServices
import UIKit

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let details = UILabel()
    private let message = UILabel()
    private let passphrase = UITextField()
    private let fillButton = UIButton(type: .system)
    private var service: ASCredentialServiceIdentifier?

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        // Apple orders the identifiers from most to least specific. Never fall back to a broader site.
        service = serviceIdentifiers.first
        updateRequest()
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        cancel(.userInteractionRequired)
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        cancel(.userInteractionRequired)
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground

        let title = UILabel()
        title.text = "openPass Password AutoFill"
        title.font = .preferredFont(forTextStyle: .title2)
        title.accessibilityTraits = .header
        for label in [title, details, message] {
            label.numberOfLines = 0
            label.adjustsFontForContentSizeCategory = true
        }

        passphrase.isSecureTextEntry = true
        passphrase.autocapitalizationType = .none
        passphrase.autocorrectionType = .no
        passphrase.borderStyle = .roundedRect
        passphrase.placeholder = "Transfer passphrase"
        passphrase.accessibilityLabel = "Transfer passphrase"

        fillButton.setTitle("Fill password", for: .normal)
        fillButton.addTarget(self, action: #selector(fill), for: .touchUpInside)
        let cancelButton = UIButton(type: .system)
        cancelButton.setTitle("Cancel", for: .normal)
        cancelButton.addTarget(self, action: #selector(dismissRequest), for: .touchUpInside)

        let scroll = UIScrollView()
        let stack = UIStackView(arrangedSubviews: [title, details, passphrase, fillButton, message, cancelButton])
        stack.axis = .vertical
        stack.spacing = 16
        scroll.addSubview(stack)
        view.addSubview(scroll)
        scroll.translatesAutoresizingMaskIntoConstraints = false
        stack.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor),
            scroll.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor),
            stack.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor, constant: 24),
            stack.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor, constant: -24),
            stack.leadingAnchor.constraint(equalTo: scroll.contentLayoutGuide.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: scroll.contentLayoutGuide.trailingAnchor, constant: -24),
            stack.widthAnchor.constraint(equalTo: scroll.frameLayoutGuide.widthAnchor, constant: -48),
            fillButton.heightAnchor.constraint(greaterThanOrEqualToConstant: 44),
            cancelButton.heightAnchor.constraint(greaterThanOrEqualToConstant: 44),
        ])
        NotificationCenter.default.addObserver(
            self, selector: #selector(clearPassphrase), name: .NSExtensionHostWillResignActive, object: nil
        )
        updateRequest()
    }

    override func viewWillDisappear(_ animated: Bool) {
        clearPassphrase()
        super.viewWillDisappear(animated)
    }

    private func updateRequest() {
        guard isViewLoaded else { return }
        clearPassphrase()
        message.text = ""
        let name: String?
        switch service?.type {
        case .domain:
            name = service?.identifier
        case .URL:
            name = service.flatMap { try? PasswordSite(httpsURL: $0.identifier).displayName }
        default:
            name = nil
        }
        details.text = name.map { "Fill a saved login for \($0)." } ?? "This request has no supported website."
        fillButton.isEnabled = name != nil
        passphrase.isEnabled = name != nil
    }

    @objc private func clearPassphrase() { passphrase.text = "" }

    @objc private func fill() {
        guard let service, let entered = passphrase.text else { return }
        clearPassphrase()
        message.text = ""
        do {
            let file = try TransferStore.load()
            let login = try PasswordTransfer.open(file, passphrase: entered)
            let site = try PasswordSite(httpsURL: login.origin, originOnly: true)
            let matches: Bool
            switch service.type {
            case .domain: matches = site.matches(domain: service.identifier)
            case .URL: matches = site == (try? PasswordSite(httpsURL: service.identifier))
            default: matches = false
            }
            guard matches else { throw TransferError.wrongSite }
            fillButton.isEnabled = false
            extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(
                user: login.username, password: login.password
            ), completionHandler: nil)
        } catch TransferError.wrongSite {
            message.text = "The imported login belongs to a different website."
        } catch TransferError.expired {
            message.text = "This copy expired. Import a fresh login."
        } catch {
            message.text = "Could not open the login. Check the transfer passphrase and the imported file."
        }
        if let text = message.text, !text.isEmpty {
            UIAccessibility.post(notification: .announcement, argument: text)
        }
    }

    @objc private func dismissRequest() {
        clearPassphrase()
        cancel(.userCanceled)
    }

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }
}

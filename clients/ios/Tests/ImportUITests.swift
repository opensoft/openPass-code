import XCTest

final class ImportUITests: XCTestCase {
    private let fixtureName = "openpass-qa-login"
    private let passphrase = "synthetic-transfer-passphrase"

    override func setUp() {
        continueAfterFailure = false
    }

    func testImportAnEncryptedLogin() {
        let app = XCUIApplication()
        app.launch()
        app.buttons["Choose encrypted login"].tap()
        chooseFixture(in: app)

        let protectedField = app.secureTextFields["Transfer passphrase"]
        XCTAssertTrue(protectedField.waitForExistence(timeout: 8))
        protectedField.tap()
        protectedField.typeText("incorrect-transfer-passphrase")
        app.buttons["Import login"].tap()
        XCTAssertTrue(app.staticTexts["Could not import the login. Check the transfer passphrase and try again."]
            .waitForExistence(timeout: 8))

        protectedField.tap()
        protectedField.typeText(passphrase)
        app.buttons["Import login"].tap()
        XCTAssertTrue(app.staticTexts["Imported one login for xn--bcher-kva.example:8443."]
            .waitForExistence(timeout: 8))
        XCTAssertFalse(protectedField.exists)
    }

    func testRemoveAnImportedLogin() {
        let app = XCUIApplication()
        app.launch()
        app.buttons["Remove imported login"].tap()
        XCTAssertTrue(app.staticTexts["No imported login is stored in openPass AutoFill."]
            .waitForExistence(timeout: 8))
    }

    func testSafariSystemAutofill() {
        let app = XCUIApplication()
        app.launch()
        app.buttons["Choose encrypted login"].tap()
        chooseFixture(in: app, named: "openpass-qa-safari")
        let transferField = app.secureTextFields["Transfer passphrase"]
        XCTAssertTrue(transferField.waitForExistence(timeout: 8))
        transferField.tap()
        transferField.typeText(passphrase)
        app.buttons["Import login"].tap()
        XCTAssertTrue(app.staticTexts["Imported one login for 127.0.0.1:8443."]
            .waitForExistence(timeout: 8))

        enableOpenPassProvider()

        let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")
        safari.activate()
        if let firstRun = visible(safari.buttons.matching(identifier: "Continue"), timeout: 3) {
            firstRun.tap()
        }
        let webPassword = safari.webViews.secureTextFields.matching(identifier: "QA password")
        guard let password = visible(webPassword, timeout: 15) else {
            XCTFail("Safari did not display the test login. " + safari.debugDescription)
            return
        }
        password.tap()

        let passwordButton = safari.buttons.matching(
            NSPredicate(format: "label MATCHES[c] %@", "Passwords|Password AutoFill|AutoFill Passwords|Other Passwords"))
        guard let autofill = visible(passwordButton) else {
            XCTFail("The system password picker action was unavailable. " + safari.debugDescription)
            return
        }
        autofill.tap()
        if let other = visible(safari.buttons.matching(NSPredicate(format: "label BEGINSWITH[c] %@", "Other Passwords")), timeout: 3) {
            other.tap()
        }
        let providers = safari.buttons.matching(NSPredicate(format: "label BEGINSWITH[c] %@", "openPass"))
        guard let provider = visible(providers) else {
            XCTFail("The Safari picker did not list openPass. " + safari.debugDescription)
            return
        }
        provider.tap()
        let confirmation = safari.secureTextFields["Transfer passphrase"]
        XCTAssertTrue(confirmation.waitForExistence(timeout: 12), safari.debugDescription)
        confirmation.tap()
        confirmation.typeText(passphrase)
        safari.buttons["Fill password"].tap()
        let submit = safari.webViews.buttons["Verify synthetic login"]
        XCTAssertTrue(submit.waitForExistence(timeout: 12), safari.debugDescription)
        submit.tap()
        XCTAssertTrue(safari.webViews.staticTexts["Synthetic Safari login verified"].waitForExistence(timeout: 12))
    }

    private func enableOpenPassProvider() {
        let settings = XCUIApplication(bundleIdentifier: "com.apple.Preferences")
        settings.launch()
        tapSettingsRow("General", in: settings)
        tapSettingsRow("AutoFill & Passwords", in: settings)

        let global = settings.switches["AutoFill Passwords and Passkeys"]
        if global.exists, (global.value as? String) == "0" {
            global.tap()
        }

        let providers = settings.switches.matching(NSPredicate(format: "label BEGINSWITH[c] %@", "openPass"))
        guard let provider = visible(providers) else {
            XCTFail("iOS settings did not list the installed openPass provider. " + settings.debugDescription)
            return
        }
        if (provider.value as? String) == "0" {
            provider.tap()
        }
        XCTAssertEqual(provider.value as? String, "1")
    }

    private func tapSettingsRow(_ title: String, in app: XCUIApplication) {
        let rows = app.staticTexts.matching(identifier: title)
        for _ in 0..<4 {
            if let row = visible(rows, timeout: 2) {
                row.tap()
                return
            }
            app.swipeUp()
        }
        XCTFail("Settings did not display " + title + ". " + app.debugDescription)
    }

    private func chooseFixture(in app: XCUIApplication, named name: String? = nil) {
        let file = app.descendants(matching: .any).matching(
            NSPredicate(format: "label BEGINSWITH %@", name ?? fixtureName))
        if let recent = visible(file, timeout: 3) {
            recent.tap()
            return
        }

        let browse = app.buttons["Browse"]
        if browse.exists && browse.isHittable {
            browse.tap()
        }
        let locations = app.staticTexts.matching(identifier: "On My iPhone")
        if visible(locations, timeout: 2) == nil, browse.exists && browse.isHittable {
            browse.tap()
        }
        guard let local = visible(locations) else {
            XCTFail("Files did not show On My iPhone. " + app.debugDescription)
            return
        }
        local.tap()

        // The hidden app title and the Files folder share the same label.
        let folders = app.descendants(matching: .any).matching(
            NSPredicate(format: "label BEGINSWITH %@", "openPass AutoFill"))
        guard let folder = visible(folders) else {
            XCTFail("Files did not show the test folder. " + app.debugDescription)
            return
        }
        folder.tap()
        guard let selected = visible(file) else {
            XCTFail("Files did not show the encrypted fixture. " + app.debugDescription)
            return
        }
        selected.tap()
    }

    private func visible(_ query: XCUIElementQuery, timeout: TimeInterval = 8) -> XCUIElement? {
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            if let element = query.allElementsBoundByIndex.first(where: { $0.isHittable }) {
                return element
            }
            RunLoop.current.run(until: Date().addingTimeInterval(0.2))
        } while Date() < deadline
        return nil
    }
}

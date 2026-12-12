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

    private func chooseFixture(in app: XCUIApplication, named name: String? = nil) {
        let choose = app.buttons["Choose encrypted login"]
        XCTAssertTrue(choose.waitForExistence(timeout: 15), app.debugDescription)
        choose.tap()
        // A cold launch can leave the import screen unchanged after the tap.
        // Never tap again over Files or after a file has already been selected.
        let cancel = app.buttons["Cancel"]
        if !cancel.waitForExistence(timeout: 10),
           !app.secureTextFields["Transfer passphrase"].exists,
           choose.exists, choose.isHittable, !cancel.exists {
            choose.tap()
        }

        let file = app.cells.matching(
            NSPredicate(format: "label BEGINSWITH %@", name ?? fixtureName))
        // Files may resume in the fixture folder, at the local root, or in Recents.
        let folders = app.cells.matching(
            NSPredicate(format: "label BEGINSWITH %@", "openPass AutoFill"))
        let locations = app.staticTexts.matching(identifier: "On My iPhone")
        let browse = app.buttons.matching(identifier: "Browse")
        var navigation = [folders, locations, browse]
        // Each Files transition gets its own bounded wait. Opening Browse can
        // consume the first wait on a cold simulator. Always inspect the new view.
        var deadline = Date().addingTimeInterval(30)
        while true {
            if let selected = file.allElementsBoundByIndex.first(where: { $0.isHittable }) {
                selected.tap()
                return
            }
            if Date() >= deadline { break }
            for index in navigation.indices {
                if let next = navigation[index].allElementsBoundByIndex.first(where: { $0.isHittable && !$0.isSelected }) {
                    next.tap()
                    navigation.remove(at: index)
                    deadline = Date().addingTimeInterval(30)
                    break
                }
            }
            RunLoop.current.run(until: Date().addingTimeInterval(0.2))
        }
        XCTFail("Files did not show the encrypted fixture. " + app.debugDescription)
    }

    #if targetEnvironment(simulator)
    func testSafariSystemAutofill() throws {
        let safari = startSafariWithImportedLogin()
        let confirmation = try openPassConfirmation(in: safari)
        confirmation.tap()
        confirmation.typeText("incorrect-transfer-passphrase")
        safari.buttons["Fill password"].tap()
        XCTAssertTrue(safari.staticTexts["Could not open the login. Check the transfer passphrase and the imported file."]
            .waitForExistence(timeout: 12))
        safari.buttons["Cancel"].tap()
        verifyBlankLogin(in: safari)

        safari.webViews.links["Open different port"].tap()
        XCTAssertTrue(safari.webViews.staticTexts["Different-port login fixture"].waitForExistence(timeout: 12))
        let otherPort = try openPassConfirmation(in: safari)
        otherPort.tap()
        otherPort.typeText(passphrase)
        safari.buttons["Fill password"].tap()
        XCTAssertTrue(safari.staticTexts["The imported login belongs to a different website."]
            .waitForExistence(timeout: 12))
        safari.buttons["Cancel"].tap()
        verifyBlankLogin(in: safari)
        safari.webViews.links["Return to approved port"].tap()
        XCTAssertTrue(safari.webViews.staticTexts["openPass Safari QA"].waitForExistence(timeout: 12))

        let retry = try openPassConfirmation(in: safari)
        retry.tap()
        retry.typeText(passphrase)
        safari.buttons["Fill password"].tap()
        let submit = safari.webViews.buttons["Verify synthetic login"]
        XCTAssertTrue(submit.waitForExistence(timeout: 12), safari.debugDescription)
        submit.tap()
        XCTAssertTrue(safari.webViews.staticTexts["Synthetic Safari login verified"].waitForExistence(timeout: 12))
    }

    func testExpiredSafariCopyCannotFill() throws {
        let safari = startSafariWithImportedLogin()
        let expired = safari.webViews.staticTexts["Synthetic copy has reached its expiry"]
        XCTAssertTrue(expired.waitForExistence(timeout: 240), "The test copy never reached its planned expiry")

        let confirmation = try openPassConfirmation(in: safari, retryDismissedPicker: true)
        confirmation.tap()
        confirmation.typeText(passphrase)
        safari.buttons["Fill password"].tap()
        XCTAssertTrue(safari.staticTexts["This copy expired. Import a fresh login."].waitForExistence(timeout: 12))
        safari.buttons["Cancel"].tap()
        verifyBlankLogin(in: safari)
    }

    private func startSafariWithImportedLogin() -> XCUIApplication {
        let app = XCUIApplication()
        app.launch()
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
        return safari
    }

    private func verifyBlankLogin(in safari: XCUIApplication) {
        let verifyBlank = safari.webViews.buttons["Check empty login"]
        XCTAssertTrue(verifyBlank.waitForExistence(timeout: 12), safari.debugDescription)
        let blank = safari.webViews.staticTexts["Both synthetic login fields are empty"]
        XCTAssertFalse(blank.exists, "A previous blank check must not satisfy a fresh request")
        verifyBlank.tap()
        XCTAssertTrue(blank.waitForExistence(timeout: 8))
    }

    private func openPassConfirmation(in safari: XCUIApplication, retryDismissedPicker: Bool = false) throws -> XCUIElement {
        try selectOpenPass(in: safari)
        let confirmation = safari.secureTextFields["Transfer passphrase"]
        // After waiting for expiry Safari can return to the form instead of
        // opening the provider. Retry once, only before entering any secret.
        if retryDismissedPicker && !confirmation.waitForExistence(timeout: 20) {
            XCTAssertTrue(safari.webViews.buttons["Check empty login"].isHittable, safari.debugDescription)
            verifyBlankLogin(in: safari)
            try selectOpenPass(in: safari)
        }
        XCTAssertTrue(confirmation.waitForExistence(timeout: 20), safari.debugDescription)
        return confirmation
    }

    private func selectOpenPass(in safari: XCUIApplication) throws {
        let webPassword = safari.webViews.secureTextFields.matching(identifier: "QA password")
        let password = try XCTUnwrap(visible(webPassword, timeout: 15),
                                     "Safari did not display the test login. " + safari.debugDescription)
        password.tap()
        let passwordButton = safari.buttons.matching(
            NSPredicate(format: "label MATCHES[c] %@", "Passwords|Password AutoFill|AutoFill Passwords|Other Passwords"))
        let autofill = try XCTUnwrap(visible(passwordButton),
                                     "The system password picker action was unavailable. " + safari.debugDescription)
        autofill.tap()
        if let other = visible(safari.buttons.matching(NSPredicate(format: "label BEGINSWITH[c] %@", "Other Passwords")), timeout: 3) {
            other.tap()
        }
        let providers = safari.buttons.matching(NSPredicate(format: "label BEGINSWITH[c] %@", "openPass"))
        let provider = try XCTUnwrap(visible(providers), "The Safari picker did not list openPass. " + safari.debugDescription)
        provider.tap()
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

        let providers = settings.switches.matching(NSPredicate(format: "label BEGINSWITH[c] %@", "openPass AutoFill"))
        let isOn = NSPredicate(format: "value == %@", "1")
        // On a cold simulator Settings can ignore a tap while presenting the row.
        // Resolve it again and retry only if the provider is still explicitly off.
        for _ in 0..<2 {
            guard let provider = visible(providers) else {
                XCTFail("iOS settings did not list the installed openPass provider. " + settings.debugDescription)
                return
            }
            if (provider.value as? String) == "1" { return }
            guard !settings.alerts.firstMatch.exists, !settings.sheets.firstMatch.exists,
                  (provider.value as? String) == "0" else { break }

            // The outer switch represents the row. Only its child is the actual control.
            let child = provider.descendants(matching: .switch).matching(
                NSPredicate(format: "label == nil OR label == ''"))
            guard let toggle = visible(child, timeout: 5) else {
                XCTFail("iOS did not expose the openPass toggle inside its provider row. " + settings.debugDescription)
                return
            }
            if (provider.value as? String) == "0" { toggle.tap() }
            let enabled = XCTNSPredicateExpectation(predicate: isOn, object: provider)
            if XCTWaiter.wait(for: [enabled], timeout: 5) == .completed { return }
            confirmOpenPassIfPrompted(in: settings)
            let settled = XCTNSPredicateExpectation(predicate: isOn, object: provider)
            if XCTWaiter.wait(for: [settled], timeout: 10) == .completed { return }
        }
        XCTFail("Settings did not enable openPass AutoFill. " + settings.debugDescription)
    }

    private func confirmOpenPassIfPrompted(in settings: XCUIApplication) {
        for prompt in [settings.alerts.firstMatch, settings.sheets.firstMatch] where prompt.exists {
            let consent = prompt.staticTexts.matching(NSPredicate(format: "label CONTAINS[c] %@", "openPass"))
            let confirm = prompt.buttons.matching(NSPredicate(
                format: "label MATCHES[c] %@", "(Allow|Enable|Turn On|OK|Continue)( openPass AutoFill)?"))
            if consent.firstMatch.exists, let action = visible(confirm, timeout: 3) {
                action.tap()
                return
            }
        }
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
    #endif
}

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

    private func chooseFixture(in app: XCUIApplication) {
        let file = app.descendants(matching: .any).matching(
            NSPredicate(format: "label BEGINSWITH %@", fixtureName))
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

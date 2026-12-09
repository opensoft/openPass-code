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
            NSPredicate(format: "label BEGINSWITH %@", fixtureName)).firstMatch
        if file.waitForExistence(timeout: 3), file.isHittable {
            file.tap()
            return
        }

        let browse = app.buttons["Browse"]
        if browse.exists && browse.isHittable {
            browse.tap()
        }
        let local = app.staticTexts["On My iPhone"].firstMatch
        if !local.exists, browse.exists && browse.isHittable {
            browse.tap()
        }
        XCTAssertTrue(local.waitForExistence(timeout: 8), app.debugDescription)
        local.tap()
        let folder = app.staticTexts["openPass AutoFill"].firstMatch
        XCTAssertTrue(folder.waitForExistence(timeout: 8), app.debugDescription)
        folder.tap()
        XCTAssertTrue(file.waitForExistence(timeout: 8), app.debugDescription)
        file.tap()
    }
}

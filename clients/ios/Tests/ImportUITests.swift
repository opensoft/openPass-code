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
        let file = app.cells.matching(
            NSPredicate(format: "label BEGINSWITH %@", fixtureName))
        // Files may resume in the fixture folder, at the local root, or in Recents.
        let folders = app.cells.matching(
            NSPredicate(format: "label BEGINSWITH %@", "openPass AutoFill"))
        let locations = app.staticTexts.matching(identifier: "On My iPhone")
        let browse = app.buttons.matching(identifier: "Browse")
        var navigation = [folders, locations, browse]
        let deadline = Date().addingTimeInterval(20)
        repeat {
            if let selected = file.allElementsBoundByIndex.first(where: { $0.isHittable }) {
                selected.tap()
                return
            }
            for index in navigation.indices {
                if let next = navigation[index].allElementsBoundByIndex.first(where: { $0.isHittable && !$0.isSelected }) {
                    next.tap()
                    navigation.remove(at: index)
                    break
                }
            }
            RunLoop.current.run(until: Date().addingTimeInterval(0.2))
        } while Date() < deadline
        XCTFail("Files did not show the encrypted fixture. " + app.debugDescription)
    }
}

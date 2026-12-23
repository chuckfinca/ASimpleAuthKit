import XCTest
@testable import ASimpleAuthKit

final class AuthErrorTests: XCTestCase {

    func testDescription_survivesBeingCaughtAsAPlainError() {
        let error: Error = AuthError.biometricsNotAvailable
        XCTAssertEqual(error.localizedDescription, "Biometric authentication is not available on this device.")
    }
}

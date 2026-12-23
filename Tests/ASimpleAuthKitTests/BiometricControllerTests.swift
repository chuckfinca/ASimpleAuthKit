import XCTest
@testable import ASimpleAuthKit

@MainActor
final class BiometricControllerTests: XCTestCase {

    private let preferences = BiometricPreferenceManager(store: MemoryStore())
    private let scanner = MockBiometricAuthenticator()
    private var authService: AuthService!
    private var controller: BiometricController!

    override func setUp() async throws {
        authService = AuthService(
            secureStorage: MockSecureStorage(),
            firebaseAuthenticator: MockFirebaseAuthenticator(),
            biometricAuthenticator: scanner,
            firebaseAuthClient: MockFirebaseAuthClient(),
            isTestMode: true)
        authService.forceStateForTesting(.signedIn(createDummyAuthUser(uid: "first")))
        controller = BiometricController(authService: authService, preferenceManager: preferences)
    }

    func testSetup_appliesOnlyToTheUserWhoDidIt() async throws {
        try await controller.completeBiometricSetup()

        let requiredForFirst = await controller.shouldRequireBiometricsForCurrentSession()
        XCTAssertTrue(requiredForFirst)

        authService.forceStateForTesting(.signedIn(createDummyAuthUser(uid: "second")))
        let requiredForSecond = await controller.shouldRequireBiometricsForCurrentSession()
        XCTAssertFalse(requiredForSecond)
    }

    func testSetup_withAFailedScan_leavesBiometricsOff() async {
        scanner.authResultProvider = { .failure(.biometricsFailed(.userCancel)) }

        do {
            try await controller.completeBiometricSetup()
            XCTFail("Expected an error")
        } catch {
            XCTAssertEqual(error as? AuthError, .biometricsFailed(.userCancel))
        }

        let isEnabled = await preferences.isBiometricEnabled
        XCTAssertFalse(isEnabled)
    }

    func testDisabling_forgetsTheUser() async throws {
        try await controller.completeBiometricSetup()
        await controller.disableBiometrics()

        let userID = await preferences.lastAuthenticatedUserID
        XCTAssertNil(userID)
        XCTAssertFalse(controller.isBiometricEnabled)
    }
}

// A package's tests run without a host app, and so without a keychain.
private actor MemoryStore: StringStore {
    private var values: [String: String] = [:]

    func string(for key: String) -> String? { values[key] }
    func set(_ value: String, for key: String) { values[key] = value }
    func removeValue(for key: String) { values[key] = nil }
}

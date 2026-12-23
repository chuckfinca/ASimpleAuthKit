import AuthenticationServices
import FirebaseAuth
import XCTest
@testable import ASimpleAuthKit

@MainActor
final class FirebaseAuthenticatorTests: XCTestCase {

    private let client = MockFirebaseAuthClient()
    private lazy var authenticator = FirebaseAuthenticator(config: AuthConfig(), firebaseAuthClient: client)

    override class func setUp() {
        super.setUp()
        configureFirebaseForTests()
    }

    func testCreateAccount_setsTheDisplayName() async throws {
        let user = newAccount()

        _ = try await authenticator.createAccountWithEmail(email: "new@example.com", password: "password", displayName: "Ada")

        XCTAssertEqual(user.changeRequest.displayName, "Ada")
    }

    func testCreateAccount_succeedsWhenOnlyTheDisplayNameFails() async throws {
        let user = newAccount()
        user.changeRequest.error = firebaseError(.networkError)

        let created = try await authenticator.createAccountWithEmail(
            email: "new@example.com", password: "password", displayName: "Ada")

        XCTAssertEqual(created.uid, user.uid)
    }

    func testPasswordReset_forAnUnknownEmail_namesTheEmail() async {
        client.mockSendPasswordResetError = firebaseError(.userNotFound)

        do {
            try await authenticator.sendPasswordResetEmail(to: "typo@example.com")
            XCTFail("Expected an error")
        } catch {
            XCTAssertEqual(error as? AuthError, .helpfulUserNotFound(email: "typo@example.com"))
        }
    }

    func testSignIn_whenTheEmailHasAnotherProvider_keepsTheCredentialToLink() async {
        let credential = createPlaceholderAuthCredential(providerID: "google.com")
        client.mockSignInWithEmailResult = .failure(firebaseError(.accountExistsWithDifferentCredential, userInfo: [
            AuthErrorUserInfoEmailKey: "existing@example.com",
            AuthErrorUserInfoUpdatedCredentialKey: credential,
        ]))

        do {
            _ = try await authenticator.signInWithEmail(email: "existing@example.com", password: "password")
            XCTFail("Expected an error")
        } catch {
            XCTAssertEqual(
                error as? AuthError,
                .accountLinkingRequired(email: "existing@example.com", attemptedProviderId: "google.com"))
        }
        XCTAssertIdentical(authenticator.pendingCredentialForLinking, credential)
    }

    func testAppleSheet_opensInThePresentingWindow() {
        let window = UIWindow()
        authenticator.appleSignInWindow = window
        XCTAssertIdentical(authenticator.presentationAnchor(for: appleController()), window)
    }

    private func appleController() -> ASAuthorizationController {
        ASAuthorizationController(authorizationRequests: [ASAuthorizationAppleIDProvider().createRequest()])
    }

    private func newAccount() -> MockFirebaseUser {
        let user = MockFirebaseUser(
            uid: "new", email: "new@example.com", displayName: nil, isAnonymous: false, providerID: "password")
        client.mockCreateUserResult = .success(MockAuthDataResult(user: user).asAuthDataResult())
        return user
    }

    private func firebaseError(_ code: AuthErrorCode.Code, userInfo: [String: Any] = [:]) -> NSError {
        NSError(domain: AuthErrorDomain, code: code.rawValue, userInfo: userInfo)
    }
}

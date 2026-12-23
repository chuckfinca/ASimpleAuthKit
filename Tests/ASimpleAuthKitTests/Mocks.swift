import Foundation
import Combine
import UIKit
import XCTest
import FirebaseAuth
import FirebaseCore
@testable import ASimpleAuthKit

// MARK: - MockSecureStorage
@MainActor
class MockSecureStorage: SecureStorageProtocol {
    var saveUserIDCallCount = 0
    var clearUserIDCallCount = 0
    private(set) var lastSavedUserID: String?

    func saveLastUserID(_ userID: String) async throws {
        saveUserIDCallCount += 1
        lastSavedUserID = userID
    }

    func getLastUserID() async -> String? {
        lastSavedUserID
    }

    func clearLastUserID() async throws {
        clearUserIDCallCount += 1
        lastSavedUserID = nil
    }
}

// MARK: - MockBiometricAuthenticator
@MainActor
class MockBiometricAuthenticator: BiometricAuthenticatorProtocol {
    var mockIsAvailable = true
    var mockBiometryType = "Mock Biometrics"
    var authResultProvider: (() -> Result<Void, AuthError>)? = { .success(()) }

    var authenticateCallCount = 0
    var lastAuthReason: String?

    var isBiometricsAvailable: Bool { mockIsAvailable }
    var biometryTypeString: String { mockBiometryType }

    func authenticate(reason: String, completion: @escaping (Result<Void, AuthError>) -> Void) {
        authenticateCallCount += 1
        lastAuthReason = reason
        let result = authResultProvider?() ?? .failure(.unknown)
        DispatchQueue.main.async { completion(result) }
    }
}

// MARK: - MockFirebaseAuthenticator
@MainActor
class MockFirebaseAuthenticator: FirebaseAuthenticatorProtocol {
    var signInWithEmailResultProvider: ((String, String) -> Result<AuthUser, AuthError>)?
    var createAccountWithEmailResultProvider: ((String, String, String?) -> Result<AuthUser, AuthError>)?
    var signInWithGoogleResultProvider: ((UIViewController) -> Result<AuthUser, AuthError>)?
    var signInWithAppleResultProvider: ((UIViewController, String) -> Result<AuthUser, AuthError>)?
    var sendPasswordResetEmailError: AuthError?
    var linkCredentialResultProvider: ((AuthCredential, FirebaseAuth.User) -> Result<AuthUser, AuthError>)?
    var sendEmailVerificationError: AuthError?

    private(set) var pendingCredentialForLinking: AuthCredential?

    var signInWithEmailCallCount = 0
    var createAccountWithEmailCallCount = 0
    var signInWithGoogleCallCount = 0
    var signInWithAppleCallCount = 0
    var sendPasswordResetEmailCallCount = 0
    var sendEmailVerificationCallCount = 0
    var linkCredentialCallCount = 0
    var clearTemporaryCredentialsCallCount = 0

    init() { }

    func signInWithEmail(email: String, password: String) async throws -> AuthUser {
        signInWithEmailCallCount += 1
        guard let provider = signInWithEmailResultProvider else {
            XCTFail("signInWithEmailResultProvider not set.")
            throw AuthError.unknown
        }
        return try processMockResult(provider(email, password))
    }

    func createAccountWithEmail(email: String, password: String, displayName: String?) async throws -> AuthUser {
        createAccountWithEmailCallCount += 1
        guard let provider = createAccountWithEmailResultProvider else {
            XCTFail("createAccountWithEmailResultProvider not set.")
            throw AuthError.unknown
        }
        return try processMockResult(provider(email, password, displayName))
    }

    func signInWithGoogle(presentingViewController: UIViewController) async throws -> AuthUser {
        signInWithGoogleCallCount += 1
        guard let provider = signInWithGoogleResultProvider else {
            XCTFail("signInWithGoogleResultProvider not set.")
            throw AuthError.unknown
        }
        return try processMockResult(provider(presentingViewController))
    }

    func signInWithApple(presentingViewController: UIViewController, rawNonce: String) async throws -> AuthUser {
        signInWithAppleCallCount += 1
        guard let provider = signInWithAppleResultProvider else {
            XCTFail("signInWithAppleResultProvider not set.")
            throw AuthError.unknown
        }
        return try processMockResult(provider(presentingViewController, rawNonce))
    }

    func sendEmailVerification(to firebaseUser: User) async throws {
        sendEmailVerificationCallCount += 1
        if let error = sendEmailVerificationError { throw error }
    }

    func sendPasswordResetEmail(to email: String) async throws {
        sendPasswordResetEmailCallCount += 1
        if let error = sendPasswordResetEmailError { throw error }
    }

    func linkCredential(_ credentialToLink: AuthCredential, to user: FirebaseAuth.User) async throws -> AuthUser {
        linkCredentialCallCount += 1
        guard let provider = linkCredentialResultProvider else {
            XCTFail("linkCredentialResultProvider not set.")
            throw AuthError.unknown
        }
        return try processMockResult(provider(credentialToLink, user))
    }

    func clearTemporaryCredentials() {
        clearTemporaryCredentialsCallCount += 1
        pendingCredentialForLinking = nil
    }

    func forcePendingCredentialForLinking(_ cred: AuthCredential?) {
        self.pendingCredentialForLinking = cred
    }

    private func processMockResult(_ result: Result<AuthUser, AuthError>) throws -> AuthUser {
        switch result {
        case .success(let user): return user
        case .failure(let error): throw error
        }
    }
}

// MARK: - MockFirebaseAuthClient
@MainActor
class MockFirebaseAuthClient: FirebaseAuthClientProtocol {
    var mockCurrentUser: FirebaseAuth.User?
    var mockSignOutError: Error?
    var mockSignInWithEmailResult: Result<AuthDataResult, Error>?
    var mockCreateUserResult: Result<AuthDataResult, Error>?
    var mockSendEmailVerificationError: Error?
    var mockSendPasswordResetError: Error?
    var mockSignInWithCredentialResult: Result<AuthDataResult, Error>?
    var mockLinkCredentialResult: Result<AuthDataResult, Error>?
    var mockIDToken: String = "mock-id-token-12345"
    var mockIDTokenError: Error?

    var getIDTokenCallCount = 0
    var signOutCallCount = 0
    var addStateDidChangeListenerCallCount = 0
    var removeStateDidChangeListenerCallCount = 0

    private var listeners: [Int: (FirebaseAuth.Auth, FirebaseAuth.User?) -> Void] = [:]
    private var nextListenerHandle: Int = 0

    var currentUser: FirebaseAuth.User? { mockCurrentUser }

    func addStateDidChangeListener(_ listener: @escaping (FirebaseAuth.Auth, FirebaseAuth.User?) -> Void) -> AuthStateDidChangeListenerHandle {
        addStateDidChangeListenerCallCount += 1
        let handle = nextListenerHandle
        listeners[handle] = listener
        nextListenerHandle += 1
        return handle as AuthStateDidChangeListenerHandle
    }

    func removeStateDidChangeListener(_ handle: AuthStateDidChangeListenerHandle) {
        removeStateDidChangeListenerCallCount += 1
        listeners.removeValue(forKey: handle as! Int)
    }

    func signOut() throws {
        signOutCallCount += 1
        if let error = mockSignOutError { throw error }
        mockCurrentUser = nil
        simulateAuthStateChange(to: nil)
    }

    func simulateAuthStateChange(to user: FirebaseAuth.User?) {
        mockCurrentUser = user
        for listener in listeners.values {
            listener(Auth.auth(), user)
        }
    }

    func signIn(withEmail email: String, password: String) async throws -> AuthDataResult {
        guard let result = mockSignInWithEmailResult else {
            XCTFail("mockSignInWithEmailResult not set.")
            throw AuthError.unknown
        }
        return try result.get()
    }

    func createUser(withEmail email: String, password: String) async throws -> AuthDataResult {
        guard let result = mockCreateUserResult else {
            XCTFail("mockCreateUserResult not set.")
            throw AuthError.unknown
        }
        return try result.get()
    }

    func sendEmailVerification(for user: FirebaseAuth.User) async throws {
        if let error = mockSendEmailVerificationError { throw error }
    }

    func sendPasswordReset(withEmail email: String) async throws {
        if let error = mockSendPasswordResetError { throw error }
    }

    func signIn(with credential: AuthCredential) async throws -> AuthDataResult {
        guard let result = mockSignInWithCredentialResult else {
            XCTFail("mockSignInWithCredentialResult not set.")
            throw AuthError.unknown
        }
        return try result.get()
    }

    func link(user: FirebaseAuth.User, with credential: AuthCredential) async throws -> AuthDataResult {
        guard let result = mockLinkCredentialResult else {
            XCTFail("mockLinkCredentialResult not set.")
            throw AuthError.unknown
        }
        return try result.get()
    }

    func getIDToken(for user: FirebaseAuth.User, forcingRefresh: Bool = false) async throws -> String {
        getIDTokenCallCount += 1
        if let error = mockIDTokenError {
            throw error
        }
        return mockIDToken
    }
}

// MARK: - Test Helpers
func createDummyAuthUser(uid: String = "dummyUID", email: String? = "dummy@test.com", displayName: String? = "Dummy", isAnonymous: Bool = false, providerID: String? = "password") -> AuthUser {
    return AuthUser(uid: uid, email: email, displayName: displayName, isAnonymous: isAnonymous, providerID: providerID)
}

func createDummyFirebaseUser(uid: String = "dummyUID", email: String? = "dummy@test.com", displayName: String? = "Dummy", isAnonymous: Bool = false, providerID: String? = "password") -> FirebaseAuth.User {
    return MockFirebaseUser(uid: uid, email: email, displayName: displayName, isAnonymous: isAnonymous, providerID: providerID).asFirebaseAuthUser()
}

class DummyViewController: UIViewController { }

func createPlaceholderAuthCredential(providerID: String = "password") -> AuthCredential {
    switch providerID {
    case "google.com": return GoogleAuthProvider.credential(withIDToken: "dummyGoogleIDToken", accessToken: "dummyGoogleAccessToken")
    case "apple.com": return OAuthProvider.appleCredential(withIDToken: "dummyAppleIDToken", rawNonce: "dummyRawNonce", fullName: nil)
    default: return EmailAuthProvider.credential(withEmail: "test@example.com", password: "password")
    }
}

/// Stands in for Firebase's `User`, which has no public initializer. Firebase 10's Auth is Objective-C, so its
/// properties are looked up by selector and any object that answers them will do.
class MockFirebaseUser: NSObject {
    @objc let uid: String
    @objc let email: String?
    @objc let displayName: String?
    @objc let isAnonymous: Bool
    @objc let isEmailVerified = false
    @objc let providerData: [NSObject]
    @objc(profileChangeRequest) let changeRequest = MockProfileChangeRequest()

    init(uid: String, email: String?, displayName: String?, isAnonymous: Bool, providerID: String?) {
        self.uid = uid
        self.email = email
        self.displayName = displayName
        self.isAnonymous = isAnonymous
        self.providerData = [MockUserInfo(providerID: providerID ?? "")]
    }

    func asFirebaseAuthUser() -> User {
        unsafeBitCast(self, to: User.self)
    }
}

class MockProfileChangeRequest: NSObject {
    @objc var displayName: String?
    var error: Error?

    @objc(commitChangesWithCompletion:)
    func commitChanges(completion: ((Error?) -> Void)?) {
        completion?(error)
    }
}

class MockAuthDataResult: NSObject {
    @objc let user: MockFirebaseUser

    init(user: MockFirebaseUser) {
        self.user = user
    }

    func asAuthDataResult() -> AuthDataResult {
        unsafeBitCast(self, to: AuthDataResult.self)
    }
}

private class MockUserInfo: NSObject, UserInfo {
    let providerID: String
    let uid = "mock-provider-uid"
    let displayName: String? = nil
    let email: String? = nil
    let phoneNumber: String? = nil
    let photoURL: URL? = nil

    init(providerID: String) {
        self.providerID = providerID
    }
}

// MARK: - Firebase configuration

/// Made up: Firebase only has to accept its shape, and no test reaches the network.
func testFirebaseOptions() -> FirebaseOptions {
    let options = FirebaseOptions(googleAppID: "1:1234567890:ios:abcdef1234567890", gcmSenderID: "1234567890")
    options.apiKey = "dummy-api-key"
    options.projectID = "asimpleauthkit-tests"
    return options
}

func configureFirebaseForTests() {
    if FirebaseApp.app() == nil {
        FirebaseApp.configure(options: testFirebaseOptions())
    }
}

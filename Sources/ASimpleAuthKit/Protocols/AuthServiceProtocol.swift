import Foundation
import Combine
import UIKit
import FirebaseAuth

@MainActor
public protocol AuthServiceProtocol: ObservableObject {
    var state: AuthState { get }
    var statePublisher: Published<AuthState>.Publisher { get }
    var lastError: AuthError? { get }
    var lastErrorPublisher: Published<AuthError?>.Publisher { get }

    var biometryTypeString: String { get }
    var isBiometricsAvailable: Bool { get }

    func createAccountWithEmail(email: String, password: String, displayName: String?) async
    func sendVerificationEmail() async

    func signInWithEmail(email: String, password: String) async
    func signInWithGoogle(presentingViewController: UIViewController) async
    func signInWithApple(presentingViewController: UIViewController) async
    func sendPasswordResetEmail(to email: String) async

    func signOut() async

    /// Moves from `.signedOut` to `.requiresBiometrics`; does nothing in any other state.
    func requireBiometricAuthentication()

    /// Asks for a scan without changing `state`, to check that biometrics work before relying on them.
    func testBiometricAuthentication() async throws

    /// Moves from `.requiresBiometrics` to `.signedIn` if the scan succeeds.
    func authenticateWithBiometrics(reason: String) async

    /// Gives up on account linking or a merge conflict, and returns to `.signedOut`.
    func resolvePendingAction()

    /// Clears `lastError` and returns to `.signedOut` for another attempt. It does not end a Firebase session: use
    /// `signOut()` for that.
    func resetAuthenticationState()

    /// The signed-in user's Firebase ID token, for your server to verify.
    func getIDToken(forcingRefresh: Bool) async throws -> String

    /// Stops listening to Firebase.
    func invalidate()
}

public extension AuthServiceProtocol {
    func authenticateWithBiometrics(reason: String = "Sign in to your account") async {
        await authenticateWithBiometrics(reason: reason)
    }

    func createAccountWithEmail(email: String, password: String) async {
        await createAccountWithEmail(email: email, password: password, displayName: nil)
    }
}

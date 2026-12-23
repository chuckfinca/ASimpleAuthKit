import Combine
import FirebaseAuth
import FirebaseCore
import Foundation
import os
import UIKit

@MainActor
public class AuthService: ObservableObject, AuthServiceProtocol {

    @Published public private(set) var state: AuthState = .unknown
    @Published public private(set) var lastError: AuthError? = nil

    public var statePublisher: Published<AuthState>.Publisher { $state }
    public var lastErrorPublisher: Published<AuthError?>.Publisher { $lastError }

    public var biometryTypeString: String {
        biometricAuthenticator.biometryTypeString
    }

    public var isBiometricsAvailable: Bool {
        biometricAuthenticator.isBiometricsAvailable
    }

    private let firebaseAuthenticator: FirebaseAuthenticatorProtocol
    private let biometricAuthenticator: BiometricAuthenticatorProtocol
    private let secureStorage: SecureStorageProtocol
    private let firebaseAuthClient: FirebaseAuthClientProtocol

    private var authStateHandle: AuthStateDidChangeListenerHandle?
    private var isSigningOutManually = false
    internal var isTestMode: Bool

    /// The credential of a sign-in that found an account with another provider. It is linked once the person has
    /// signed in to that account.
    internal var pendingCredentialToLinkAfterReauth: AuthCredential?
    private var emailForLinking: String?

    internal init(
        secureStorage: SecureStorageProtocol,
        firebaseAuthenticator: FirebaseAuthenticatorProtocol,
        biometricAuthenticator: BiometricAuthenticatorProtocol,
        firebaseAuthClient: FirebaseAuthClientProtocol,
        isTestMode: Bool = false
    ) {
        self.secureStorage = secureStorage
        self.firebaseAuthenticator = firebaseAuthenticator
        self.biometricAuthenticator = biometricAuthenticator
        self.firebaseAuthClient = firebaseAuthClient
        self.isTestMode = isTestMode

        authStateHandle = firebaseAuthClient.addStateDidChangeListener { [weak self] _, user in
            Task { @MainActor in
                await self?.handleAuthStateChange(firebaseUser: user)
            }
        }

        Task { [weak self] in
            await self?.handleAuthStateChange(firebaseUser: firebaseAuthClient.currentUser)
        }
    }

    public convenience init(config: AuthConfig) {
        self.init(config: config, firebaseAuthClient: LiveFirebaseAuthClient(), app: nil)
    }

    /// For an app with more than one Firebase project, or one that tests against the Firebase Auth emulator.
    /// Connecting to an emulator signs out whoever was signed in to `app`.
    public convenience init(config: AuthConfig, app: FirebaseApp, emulatorHost: String? = nil, emulatorPort: Int? = nil) {
        let client = LiveFirebaseAuthClient(app: app)
        if let emulatorHost, let emulatorPort {
            // A token from the real project would be sent to the emulator, which rejects it.
            try? client.signOut()
            client.auth.useEmulator(withHost: emulatorHost, port: emulatorPort)
        }
        self.init(config: config, firebaseAuthClient: client, app: app)
    }

    private convenience init(config: AuthConfig, firebaseAuthClient: LiveFirebaseAuthClient, app: FirebaseApp?) {
        self.init(
            secureStorage: KeychainStorage(accessGroup: config.keychainAccessGroup),
            firebaseAuthenticator: FirebaseAuthenticator(config: config, firebaseAuthClient: firebaseAuthClient, app: app),
            biometricAuthenticator: BiometricAuthenticator(),
            firebaseAuthClient: firebaseAuthClient
        )
    }

    deinit {
        guard let authStateHandle else { return }
        Task { @MainActor [firebaseAuthClient] in
            firebaseAuthClient.removeStateDidChangeListener(authStateHandle)
        }
    }

    public func invalidate() {
        guard let authStateHandle else { return }
        firebaseAuthClient.removeStateDidChangeListener(authStateHandle)
        self.authStateHandle = nil
    }

    // MARK: - Signing in and out

    public func signInWithEmail(email: String, password: String) async {
        await performAuthOperation(.signIn) {
            try await self.firebaseAuthenticator.signInWithEmail(email: email, password: password)
        }
    }

    public func createAccountWithEmail(email: String, password: String, displayName: String? = nil) async {
        await performAuthOperation(.signUp) {
            try await self.firebaseAuthenticator.createAccountWithEmail(
                email: email, password: password, displayName: displayName)
        }
    }

    public func signInWithGoogle(presentingViewController: UIViewController) async {
        await performAuthOperation(.signIn) {
            try await self.firebaseAuthenticator.signInWithGoogle(presentingViewController: presentingViewController)
        }
    }

    public func signInWithApple(presentingViewController: UIViewController) async {
        await performAuthOperation(.signIn) {
            try await self.firebaseAuthenticator.signInWithApple(
                presentingViewController: presentingViewController, rawNonce: AuthUtilities.randomNonceString())
        }
    }

    public func signOut() async {
        // Firebase also reports the sign-out to handleAuthStateChange, which would clear everything a second time.
        isSigningOutManually = true
        defer { isSigningOutManually = false }

        lastError = nil
        signOutOfFirebase()
        await clearLocalUserDataAndSetSignedOutState()
    }

    // MARK: - Emails

    public func sendVerificationEmail() async {
        guard case .signedIn(let user) = state,
              let firebaseUser = firebaseAuthClient.currentUser,
              firebaseUser.uid == user.uid else {
            Logger.auth.error("No verification email sent: nobody is signed in")
            return
        }
        guard !firebaseUser.isEmailVerified else { return }

        await whileAuthenticating("Sending verification email...") {
            try await self.firebaseAuthenticator.sendEmailVerification(to: firebaseUser)
        }
    }

    public func sendPasswordResetEmail(to email: String) async {
        guard !email.isEmpty else {
            lastError = .configurationError("Email address cannot be empty for password reset.")
            return
        }
        await whileAuthenticating("Sending reset email...") {
            try await self.firebaseAuthenticator.sendPasswordResetEmail(to: email)
        }
    }

    private func whileAuthenticating(_ message: String, _ action: () async throws -> Void) async {
        let previousState = state
        setState(.authenticating(message))
        lastError = nil
        do {
            try await action()
        } catch {
            lastError = error as? AuthError ?? .unknown
        }
        setState(previousState)
    }

    // MARK: - Biometrics

    public func requireBiometricAuthentication() {
        guard state == .signedOut, isBiometricsAvailable else {
            Logger.auth.error("Biometrics not required: only possible when signed out, on a device that has them set up")
            return
        }
        setState(.requiresBiometrics)
    }

    public func testBiometricAuthentication() async throws {
        guard isBiometricsAvailable else { throw AuthError.biometricsNotAvailable }
        try await scanBiometrics(reason: "Verify biometric authentication works")
    }

    public func authenticateWithBiometrics(reason: String = "Sign in to your account") async {
        guard state == .requiresBiometrics else { return }
        guard let uid = firebaseAuthClient.currentUser?.uid else {
            lastError = .configurationError("Biometrics required but no Firebase user found.")
            await clearLocalUserDataAndSetSignedOutState()
            return
        }

        setState(.authenticating(biometryTypeString))
        lastError = nil
        do {
            try await scanBiometrics(reason: reason)
        } catch {
            lastError = error as? AuthError ?? .unknown
            setState(.requiresBiometrics)
            return
        }

        // The session may have ended, or changed hands, during the scan.
        guard let user = firebaseAuthClient.currentUser, user.uid == uid else {
            lastError = .unknown
            await clearLocalUserDataAndSetSignedOutState()
            return
        }
        setState(.signedIn(AuthUser(firebaseUser: user)))
    }

    private func scanBiometrics(reason: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            biometricAuthenticator.authenticate(reason: reason) { continuation.resume(with: $0) }
        }
    }

    // MARK: - Resolving

    public func resolvePendingAction() {
        guard state.isPendingResolution else { return }
        resetAuthenticationState()
    }

    public func resetAuthenticationState() {
        forgetAuthAttempt()
        lastError = nil
        setState(.signedOut)
    }

    // MARK: - ID token

    public func getIDToken(forcingRefresh: Bool = false) async throws -> String {
        guard case .signedIn(let user) = state else {
            throw AuthError.configurationError("No user is currently signed in.")
        }
        guard let firebaseUser = firebaseAuthClient.currentUser else {
            throw AuthError.configurationError("Firebase user not available.")
        }
        guard firebaseUser.uid == user.uid else {
            throw AuthError.configurationError("User authentication state is inconsistent.")
        }

        do {
            return try await firebaseAuthClient.getIDToken(for: firebaseUser, forcingRefresh: forcingRefresh)
        } catch {
            Logger.auth.failure("Getting the ID token", error)
            throw AuthError.makeFirebaseAuthError(error)
        }
    }

    // MARK: - Running a sign-in

    fileprivate enum AuthAction { case signIn, signUp }

    private func performAuthOperation(_ action: AuthAction, _ authenticate: () async throws -> AuthUser) async {
        guard state.allows(action) else {
            Logger.auth.error("Sign-in ignored: another is under way, or someone is signed in")
            return
        }

        let isLinking = pendingCredentialToLinkAfterReauth != nil
        if isLinking {
            setState(.authenticating("Verifying existing account..."))
        } else {
            forgetAuthAttempt()
            lastError = nil
            setState(.authenticating(action == .signUp ? "Creating Account..." : "Signing In..."))
        }

        do {
            let user = try await authenticate()
            if isLinking, let credential = pendingCredentialToLinkAfterReauth {
                await link(credential, to: user)
            } else {
                await finishSignIn(user)
            }
        } catch {
            await handleSignInError(error as? AuthError ?? .unknown, wasLinking: isLinking)
        }
    }

    private func handleSignInError(_ error: AuthError, wasLinking: Bool) async {
        lastError = error

        switch error {
        case .emailAlreadyInUseDuringCreation(let email):
            pendingCredentialToLinkAfterReauth = nil
            setState(.emailInUseSuggestSignIn(email: email))

        case .accountLinkingRequired(let email, let attemptedProviderId):
            pendingCredentialToLinkAfterReauth = firebaseAuthenticator.pendingCredentialForLinking
            emailForLinking = email
            setState(.requiresAccountLinking(
                email: email,
                attemptedProviderId: attemptedProviderId ?? pendingCredentialToLinkAfterReauth?.provider))

        case .mergeConflictError:
            setState(.requiresMergeConflictResolution)

        case .reauthenticationRequired:
            await clearLocalUserDataAndSetSignedOutState()

        default:
            if wasLinking {
                setState(.requiresAccountLinking(
                    email: emailForLinking ?? "linking email",
                    attemptedProviderId: pendingCredentialToLinkAfterReauth?.provider))
            } else {
                await clearLocalUserDataAndSetSignedOutState()
            }
        }
    }

    private func link(_ credential: AuthCredential, to user: AuthUser) async {
        do {
            guard let firebaseUser = firebaseAuthClient.currentUser, firebaseUser.uid == user.uid else {
                throw AuthError.accountLinkingError("User mismatch during link finalization.")
            }
            setState(.authenticating("Linking Account..."))
            let linkedUser = try await firebaseAuthenticator.linkCredential(credential, to: firebaseUser)
            forgetAuthAttempt()
            lastError = nil
            await finishSignIn(linkedUser)
        } catch {
            // The person did sign in to the existing account. Unless that session ends too, the app shows them signed
            // out now and signed in at the next launch.
            signOutOfFirebase()
            lastError = error as? AuthError ?? .unknown
            await clearLocalUserDataAndSetSignedOutState()
        }
    }

    private func finishSignIn(_ user: AuthUser) async {
        if !user.isAnonymous {
            do {
                try await secureStorage.saveLastUserID(user.uid)
            } catch {
                Logger.auth.failure("Saving the last user to the keychain", error)
            }
        }
        setState(.signedIn(user))
    }

    // MARK: - Helpers

    private func setState(_ newState: AuthState) {
        guard newState != state else { return }
        state = newState
    }

    private func forgetAuthAttempt() {
        pendingCredentialToLinkAfterReauth = nil
        emailForLinking = nil
        firebaseAuthenticator.clearTemporaryCredentials()
    }

    private func signOutOfFirebase() {
        do {
            try firebaseAuthClient.signOut()
        } catch {
            Logger.auth.failure("Signing out", error)
            lastError = AuthError.makeFirebaseAuthError(error)
        }
    }

    private func clearLocalUserDataAndSetSignedOutState() async {
        do {
            try await secureStorage.clearLastUserID()
        } catch {
            Logger.auth.failure("Clearing the last user from the keychain", error)
        }
        forgetAuthAttempt()
        setState(.signedOut)
    }

    // MARK: - Changes from Firebase

    internal func handleAuthStateChange(firebaseUser: FirebaseAuth.User?) async {
        // While a sign-in is under way, its own result decides the state.
        guard !isTestMode, !isSigningOutManually, !state.isAuthenticating else { return }

        if let firebaseUser {
            guard !state.isPendingResolution, state != .requiresBiometrics else { return }
            setState(.signedIn(AuthUser(firebaseUser: firebaseUser)))
        } else if state != .signedOut {
            await clearLocalUserDataAndSetSignedOutState()
            lastError = nil
        }
    }

    #if DEBUG
        internal func forceStateForTesting(_ state: AuthState) {
            guard isTestMode else { return }
            setState(state)
        }
    #endif
}

fileprivate extension AuthState {
    func allows(_ action: AuthService.AuthAction) -> Bool {
        switch self {
        case .signedOut:
            return true
        case .requiresBiometrics, .requiresAccountLinking, .requiresMergeConflictResolution, .emailInUseSuggestSignIn:
            return action == .signIn
        case .unknown, .authenticating, .signedIn:
            return false
        }
    }
}

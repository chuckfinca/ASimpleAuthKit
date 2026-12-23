import AuthenticationServices
import FirebaseAuth
import FirebaseCore
import GoogleSignIn
import os
import UIKit

@MainActor
internal class FirebaseAuthenticator: NSObject, FirebaseAuthenticatorProtocol {

    private let config: AuthConfig
    private let firebaseAuthClient: FirebaseAuthClientProtocol
    private let app: FirebaseApp?

    private var appleSignInContinuation: CheckedContinuation<AuthUser, Error>?
    private var appleSignInNonce: String?
    weak var appleSignInWindow: UIWindow?

    /// What the person just tried to sign in with, when their email already belongs to an account with another provider.
    private(set) var pendingCredentialForLinking: AuthCredential?

    internal init(config: AuthConfig, firebaseAuthClient: FirebaseAuthClientProtocol, app: FirebaseApp? = nil) {
        self.config = config
        self.firebaseAuthClient = firebaseAuthClient
        self.app = app
        super.init()
    }

    func clearTemporaryCredentials() {
        pendingCredentialForLinking = nil
        appleSignInNonce = nil
    }

    // MARK: - Email and password

    func signInWithEmail(email: String, password: String) async throws -> AuthUser {
        do {
            return signedIn(try await firebaseAuthClient.signIn(withEmail: email, password: password).user)
        } catch {
            throw processFirebaseError(error, during: "Email sign-in", emailForContext: email)
        }
    }

    func createAccountWithEmail(email: String, password: String, displayName: String?) async throws -> AuthUser {
        let firebaseUser: FirebaseAuth.User
        do {
            firebaseUser = try await firebaseAuthClient.createUser(withEmail: email, password: password).user
        } catch {
            throw processFirebaseError(error, during: "Account creation", emailForContext: email)
        }

        if let displayName, !displayName.isEmpty {
            await setDisplayName(displayName, of: firebaseUser)
        }
        return signedIn(firebaseAuthClient.currentUser ?? firebaseUser)
    }

    // The account exists by now, so a failure here must not look like a failed sign-up: trying again would only find
    // the email already in use.
    private func setDisplayName(_ displayName: String, of user: FirebaseAuth.User) async {
        let changeRequest = user.createProfileChangeRequest()
        changeRequest.displayName = displayName
        do {
            try await changeRequest.commitChanges()
        } catch {
            Logger.auth.failure("Setting the new account's display name", error)
        }
    }

    func sendEmailVerification(to firebaseUser: FirebaseAuth.User) async throws {
        guard !firebaseUser.isEmailVerified else { return }
        do {
            try await firebaseAuthClient.sendEmailVerification(for: firebaseUser)
        } catch {
            Logger.auth.failure("Sending the verification email", error)
            throw AuthError.makeFirebaseAuthError(error)
        }
    }

    func sendPasswordResetEmail(to email: String) async throws {
        do {
            try await firebaseAuthClient.sendPasswordReset(withEmail: email)
        } catch {
            throw processFirebaseError(error, during: "Sending the password reset email", emailForContext: email)
        }
    }

    // MARK: - Google

    func signInWithGoogle(presentingViewController: UIViewController) async throws -> AuthUser {
        guard let clientID = (app ?? FirebaseApp.app())?.options.clientID else {
            throw AuthError.configurationError("Google Sign-In: Firebase Client ID missing.")
        }
        if GIDSignIn.sharedInstance.configuration?.clientID != clientID {
            GIDSignIn.sharedInstance.configuration = GIDConfiguration(clientID: clientID)
        }

        let googleUser: GIDGoogleUser
        do {
            googleUser = try await GIDSignIn.sharedInstance.signIn(withPresenting: presentingViewController).user
        } catch {
            throw processProviderError(error, provider: "Google")
        }
        guard let idToken = googleUser.idToken?.tokenString else {
            throw AuthError.providerSpecificError(provider: "Google", underlyingError: nil)
        }

        let credential = GoogleAuthProvider.credential(
            withIDToken: idToken, accessToken: googleUser.accessToken.tokenString)
        do {
            return signedIn(try await firebaseAuthClient.signIn(with: credential).user)
        } catch {
            throw processFirebaseError(
                error, during: "Google sign-in", attemptedCredential: credential,
                emailForContext: googleUser.profile?.email)
        }
    }

    // MARK: - Apple

    func signInWithApple(presentingViewController: UIViewController, rawNonce: String) async throws -> AuthUser {
        appleSignInNonce = rawNonce
        appleSignInWindow = presentingViewController.viewIfLoaded?.window

        let request = ASAuthorizationAppleIDProvider().createRequest()
        request.requestedScopes = [.fullName, .email]
        request.nonce = AuthUtilities.sha256(rawNonce)

        let authorizationController = ASAuthorizationController(authorizationRequests: [request])
        authorizationController.delegate = self
        authorizationController.presentationContextProvider = self

        return try await withCheckedThrowingContinuation { continuation in
            appleSignInContinuation = continuation
            authorizationController.performRequests()
        }
    }

    private func finishAppleSignIn(with authorization: ASAuthorization) async throws -> AuthUser {
        guard let nonce = appleSignInNonce else {
            throw AuthError.configurationError("Apple Sign-In: Nonce missing.")
        }
        appleSignInNonce = nil

        guard let appleID = authorization.credential as? ASAuthorizationAppleIDCredential,
              let idToken = appleID.identityToken.flatMap({ String(data: $0, encoding: .utf8) }) else {
            throw AuthError.providerSpecificError(provider: "Apple", underlyingError: nil)
        }

        let credential = OAuthProvider.appleCredential(
            withIDToken: idToken, rawNonce: nonce, fullName: appleID.fullName)
        do {
            let user = signedIn(try await firebaseAuthClient.signIn(with: credential).user)
            config.appleUserPersister?(appleID.user, user.uid)
            return user
        } catch {
            throw processFirebaseError(
                error, during: "Apple sign-in", attemptedCredential: credential, emailForContext: appleID.email)
        }
    }

    // MARK: - Linking

    func linkCredential(_ credentialToLink: AuthCredential, to user: FirebaseAuth.User) async throws -> AuthUser {
        do {
            return signedIn(try await firebaseAuthClient.link(user: user, with: credentialToLink).user)
        } catch {
            throw processFirebaseError(error, during: "Account linking")
        }
    }

    // MARK: - Helpers

    private func signedIn(_ firebaseUser: FirebaseAuth.User) -> AuthUser {
        pendingCredentialForLinking = nil
        return AuthUser(firebaseUser: firebaseUser)
    }

    private func processProviderError(_ error: Error, provider: String) -> AuthError {
        let authError = AuthError.makeProviderSpecificError(provider: provider, error: error)
        if authError != .cancelled {
            Logger.auth.failure("\(provider) sign-in", error)
        }
        return authError
    }

    private func processFirebaseError(
        _ error: Error,
        during action: String,
        attemptedCredential: AuthCredential? = nil,
        emailForContext: String? = nil
    ) -> AuthError {
        Logger.auth.failure(action, error)

        let nsError = error as NSError
        guard nsError.domain == AuthErrorDomain else { return .makeFirebaseAuthError(error) }

        switch nsError.code {
        case AuthErrorCode.accountExistsWithDifferentCredential.rawValue:
            let emails = [nsError.userInfo[AuthErrorUserInfoEmailKey] as? String, emailForContext]
            let email = emails.compactMap { $0 }.first { !$0.isEmpty } ?? "Please try again"

            // Apple's credential can be used only once, so Firebase returns a fresh one to link with.
            let updatedCredential = nsError.userInfo[AuthErrorUserInfoUpdatedCredentialKey] as? AuthCredential
            guard let credential = updatedCredential ?? attemptedCredential else { return .missingLinkingInfo }
            pendingCredentialForLinking = credential
            return .accountLinkingRequired(email: email, attemptedProviderId: credential.provider)

        case AuthErrorCode.emailAlreadyInUse.rawValue:
            pendingCredentialForLinking = nil
            return .emailAlreadyInUseDuringCreation(email: emailForContext ?? "The provided email")

        case AuthErrorCode.credentialAlreadyInUse.rawValue:
            return .mergeConflictError("This sign-in method is already associated with a different user account.")

        case AuthErrorCode.invalidCredential.rawValue:
            return .helpfulInvalidCredential(email: emailForContext ?? "unknown")

        case AuthErrorCode.userNotFound.rawValue:
            return .helpfulUserNotFound(email: emailForContext ?? "unknown")

        default:
            return .makeFirebaseAuthError(error)
        }
    }
}

// MARK: - Apple's sign-in sheet

extension FirebaseAuthenticator: ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {

    nonisolated func authorizationController(
        controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        Task { @MainActor in
            guard let continuation = appleSignInContinuation else { return }
            appleSignInContinuation = nil
            do {
                continuation.resume(returning: try await finishAppleSignIn(with: authorization))
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    nonisolated func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        Task { @MainActor in
            guard let continuation = appleSignInContinuation else { return }
            appleSignInContinuation = nil
            appleSignInNonce = nil
            continuation.resume(throwing: processProviderError(error, provider: "Apple"))
        }
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        appleSignInWindow ?? findKeyWindowRootViewController()?.viewIfLoaded?.window ?? ASPresentationAnchor()
    }
}

# ASimpleAuthKit

[![Tests](https://github.com/chuckfinca/ASimpleAuthKit/actions/workflows/tests.yml/badge.svg)](https://github.com/chuckfinca/ASimpleAuthKit/actions/workflows/tests.yml)

Firebase sign-in for SwiftUI: email, Google and Apple, behind one observable `state`. You draw the screens; the kit runs
the sign-in, and links accounts when someone comes back with a different provider.

## Use it

Make one `AuthService`, after configuring Firebase:

```swift
import ASimpleAuthKit
import FirebaseCore
import GoogleSignIn
import SwiftUI

@main
struct ExampleApp: App {
    @StateObject private var auth: AuthService

    init() {
        FirebaseApp.configure()
        _auth = StateObject(wrappedValue: AuthService(config: AuthConfig()))
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(auth)
                .onOpenURL { GIDSignIn.sharedInstance.handle($0) }
        }
    }
}
```

Then show what `state` says:

```swift
struct RootView: View {
    @EnvironmentObject private var auth: AuthService

    var body: some View {
        switch auth.state {
        case .signedIn(let user):
            Text("Hello, \(user.displayName ?? "you")")
            Button("Sign out") { Task { await auth.signOut() } }
        case .unknown, .authenticating:
            ProgressView()
        case .requiresAccountLinking(let email, _):
            Text("\(email) already has an account. Sign in the way you did before, and we'll link the two.")
            SignInButtons()
        default:
            SignInButtons()
        }
        if let error = auth.lastError, error != .cancelled {
            Text(error.localizedDescription)
        }
    }
}

struct SignInButtons: View {
    @EnvironmentObject private var auth: AuthService

    var body: some View {
        Button("Continue with Apple") {
            guard let screen = findTopMostViewController() else { return }
            Task { await auth.signInWithApple(presentingViewController: screen) }
        }
        Button("Continue with Google") {
            guard let screen = findTopMostViewController() else { return }
            Task { await auth.signInWithGoogle(presentingViewController: screen) }
        }
    }
}
```

For email there are `signInWithEmail`, `createAccountWithEmail`, `sendVerificationEmail` and `sendPasswordResetEmail`.
`getIDToken()` returns the token your own server can verify.

## Set up

1. Add `https://github.com/chuckfinca/ASimpleAuthKit` in Xcode, or in `Package.swift`:

   ```swift
   .package(url: "https://github.com/chuckfinca/ASimpleAuthKit", .upToNextMinor(from: "0.3.0"))
   ```

2. Add your Firebase project's `GoogleService-Info.plist` to the app, and turn on the providers you want in the
   Firebase console.
3. For Google, add the plist's `REVERSED_CLIENT_ID` as a URL scheme.
4. For Apple, add the Sign in with Apple capability.

Requires iOS 16, Xcode 26 and Firebase 10.

## Good to know

- **Linking is automatic.** After `.requiresAccountLinking`, the next successful sign-in links the first provider to
  that account. `resolvePendingAction()` gives up instead.
- **Previews and tests:** views can take any `AuthServiceProtocol`, and `AuthUser.createPreviewUser()` makes a user.
- **Logs never contain** emails, user IDs or tokens, only what failed and the error code.
- **Face ID and Touch ID:** `BiometricController` checks and remembers the choice, but the kit can't yet lock a
  signed-in session: `requireBiometricAuthentication()` works only from `.signedOut`.

[Apache 2.0](LICENSE)

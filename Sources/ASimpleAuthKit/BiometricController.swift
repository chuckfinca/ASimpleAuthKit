import Foundation

/// Remembers whether the person wants Face ID or Touch ID on this device, and which user turned it on.
@MainActor
public class BiometricController: ObservableObject {

    private let authService: any AuthServiceProtocol
    private let preferenceManager: BiometricPreferenceManager

    @Published public private(set) var isBiometricEnabled: Bool = false
    @Published public private(set) var isCheckingPreferences: Bool = false

    public var isBiometricsAvailable: Bool {
        authService.isBiometricsAvailable
    }

    /// "Face ID", "Touch ID", or "Biometrics" when the device has neither.
    public var biometryTypeString: String {
        authService.biometryTypeString
    }

    public init(authService: any AuthServiceProtocol, preferenceManager: BiometricPreferenceManager) {
        self.authService = authService
        self.preferenceManager = preferenceManager

        Task {
            await loadPreferences()
        }
    }

    public func loadPreferences() async {
        isCheckingPreferences = true
        isBiometricEnabled = await preferenceManager.isBiometricEnabled
        isCheckingPreferences = false
    }

    /// Asks for a scan first, so the preference is never on for someone who can't pass it.
    public func enableBiometrics() async throws {
        guard isBiometricsAvailable else { throw AuthError.biometricsNotAvailable }
        try await authService.testBiometricAuthentication()
        await preferenceManager.setBiometricEnabled(true)
        isBiometricEnabled = true
    }

    public func disableBiometrics() async {
        await preferenceManager.setBiometricEnabled(false)
        await preferenceManager.setLastAuthenticatedUserID(nil)
        isBiometricEnabled = false
    }

    public func shouldRequireBiometricsForCurrentSession() async -> Bool {
        guard isBiometricsAvailable else { return false }
        return await isCurrentUserBiometricEnabled()
    }

    /// Does nothing unless the service is `.signedOut`.
    public func requireBiometricAuthentication() {
        authService.requireBiometricAuthentication()
    }

    public func handleSuccessfulBiometricAuth() async {
        guard let currentUser else { return }
        await preferenceManager.recordSuccessfulBiometricAuth(for: currentUser.uid)
    }

    public func clearAllPreferences() async {
        await preferenceManager.clearAllPreferences()
        isBiometricEnabled = false
    }

    /// Turns biometrics on for the signed-in user.
    public func completeBiometricSetup() async throws {
        guard let currentUser else {
            throw AuthError.configurationError("No current user for biometric setup")
        }
        try await enableBiometrics()
        await preferenceManager.setLastAuthenticatedUserID(currentUser.uid)
    }

    public func isCurrentUserBiometricEnabled() async -> Bool {
        guard let currentUser else { return false }
        return await preferenceManager.shouldRequireBiometrics(for: currentUser.uid)
    }

    private var currentUser: AuthUser? {
        guard case .signedIn(let user) = authService.state else { return nil }
        return user
    }
}

public extension BiometricController {

    static func create(with authService: any AuthServiceProtocol) -> BiometricController {
        BiometricController(authService: authService, preferenceManager: .shared)
    }
}

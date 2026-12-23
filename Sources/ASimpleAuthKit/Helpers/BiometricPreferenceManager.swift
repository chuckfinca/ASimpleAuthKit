import Foundation
import os

@MainActor
public class BiometricPreferenceManager {

    public static let shared = BiometricPreferenceManager(store: keychain)

    private enum Key {
        static let biometricEnabled = "biometric_enabled"
        static let lastAuthenticatedUserID = "biometric_last_user_id"
    }

    private let store: StringStore

    internal init(store: StringStore) {
        self.store = store
    }

    private static var keychain: Keychain {
        let service = Bundle.main.bundleIdentifier.map { "\($0).BiometricPreferences" }
            ?? "ASimpleAuthKit.BiometricPreferences.Default"
        return Keychain(service: service, accessGroup: nil)
    }

    public var isBiometricEnabled: Bool {
        get async { await value(for: Key.biometricEnabled) == "true" }
    }

    public func setBiometricEnabled(_ enabled: Bool) async {
        await setValue(enabled ? "true" : "false", for: Key.biometricEnabled)
    }

    public var lastAuthenticatedUserID: String? {
        get async { await value(for: Key.lastAuthenticatedUserID) }
    }

    public func setLastAuthenticatedUserID(_ userID: String?) async {
        await setValue(userID, for: Key.lastAuthenticatedUserID)
    }

    public func shouldRequireBiometrics(for userID: String) async -> Bool {
        let isEnabled = await isBiometricEnabled
        let lastUserID = await lastAuthenticatedUserID
        return isEnabled && lastUserID == userID
    }

    public func clearAllPreferences() async {
        await setValue(nil, for: Key.biometricEnabled)
        await setValue(nil, for: Key.lastAuthenticatedUserID)
    }

    public func recordSuccessfulBiometricAuth(for userID: String) async {
        await setBiometricEnabled(true)
        await setLastAuthenticatedUserID(userID)
    }

    private func value(for key: String) async -> String? {
        do {
            return try await store.string(for: key)
        } catch {
            Logger.auth.failure("Reading \(key) from the keychain", error)
            return nil
        }
    }

    private func setValue(_ value: String?, for key: String) async {
        do {
            if let value {
                try await store.set(value, for: key)
            } else {
                try await store.removeValue(for: key)
            }
        } catch {
            Logger.auth.failure("Writing \(key) to the keychain", error)
        }
    }
}

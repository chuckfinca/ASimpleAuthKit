import Foundation
import os

internal class KeychainStorage: SecureStorageProtocol {

    private let keychain: Keychain
    private let account = "lastUserID"

    internal init(service: String? = nil, accessGroup: String? = nil) {
        keychain = Keychain(service: service ?? Self.defaultService(accessGroup: accessGroup), accessGroup: accessGroup)
    }

    // Apps that share an access group must agree on the service name, so it can't be each app's bundle ID.
    private static func defaultService(accessGroup: String?) -> String {
        if accessGroup != nil { return "io.appsimple.ASimpleAuthKit.SharedAuth" }
        guard let bundleIdentifier = Bundle.main.bundleIdentifier else {
            fatalError("ASimpleAuthKit needs CFBundleIdentifier in the app's Info.plist.")
        }
        return bundleIdentifier
    }

    func saveLastUserID(_ userID: String) async throws {
        try await keychain.set(userID, for: account)
    }

    func getLastUserID() async -> String? {
        do {
            return try await keychain.string(for: account)
        } catch {
            Logger.auth.failure("Reading the last user from the keychain", error)
            return nil
        }
    }

    func clearLastUserID() async throws {
        try await keychain.removeValue(for: account)
    }
}

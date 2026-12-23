import Foundation
import Security

protocol StringStore: Sendable {
    func string(for key: String) async throws -> String?
    func set(_ value: String, for key: String) async throws
    func removeValue(for key: String) async throws
}

/// Strings in the keychain, readable only on this device while it is unlocked. Works off the main thread, which
/// keychain calls can block.
struct Keychain: StringStore {
    let service: String
    let accessGroup: String?

    func string(for key: String) async throws -> String? {
        try await Task.detached {
            var query = query(for: key)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne

            var item: AnyObject?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecItemNotFound { return nil }
            guard status == errSecSuccess else { throw AuthError.keychainError(status) }
            return (item as? Data).flatMap { String(data: $0, encoding: .utf8) }
        }.value
    }

    func set(_ value: String, for key: String) async throws {
        try await removeValue(for: key)
        try await Task.detached {
            var query = query(for: key)
            query[kSecValueData as String] = Data(value.utf8)
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

            let status = SecItemAdd(query as CFDictionary, nil)
            guard status == errSecSuccess else { throw AuthError.keychainError(status) }
        }.value
    }

    func removeValue(for key: String) async throws {
        try await Task.detached {
            let status = SecItemDelete(query(for: key) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw AuthError.keychainError(status)
            }
        }.value
    }

    private func query(for key: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
        query[kSecAttrAccessGroup as String] = accessGroup
        return query
    }
}

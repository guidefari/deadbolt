import CryptoKit
import Foundation
import Security

enum NotificationPreviewKeyStore {
    private static let service = "deadbolt.notification-preview.v1"

    static func publicKey(routingId: String) throws -> String {
        let key: Curve25519.KeyAgreement.PrivateKey
        if let existing = try read(routingId: routingId) {
            key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: existing)
        } else {
            key = Curve25519.KeyAgreement.PrivateKey()
            var item = try query(routingId)
            item[kSecValueData as String] = key.rawRepresentation
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let status = SecItemAdd(item as CFDictionary, nil)
            if status == errSecDuplicateItem {
                guard let saved = try read(routingId: routingId) else { throw failure(errSecItemNotFound) }
                let restored = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: saved)
                return restored.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
            }
            guard status == errSecSuccess else { throw failure(status) }
        }
        return key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
    }

    static func read(routingId: String) throws -> Data? {
        var item = try query(routingId)
        item[kSecReturnData as String] = true
        item[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data, data.count == 32 else {
            throw failure(status == errSecSuccess ? errSecDecode : status)
        }
        return data
    }

    static func remove(routingId: String) {
        guard let item = try? query(routingId) else { return }
        SecItemDelete(item as CFDictionary)
    }

    private static func query(_ route: String) throws -> [String: Any] {
        guard route.count == 64, route.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              let prefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String,
              !prefix.isEmpty, !prefix.contains("$"),
              let suffix = Bundle.main.object(forInfoDictionaryKey: "NotificationKeychainAccessGroupSuffix") as? String
        else { throw failure(errSecParam) }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: route,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessGroup as String: prefix + suffix,
        ]
    }

    private static func failure(_ status: OSStatus) -> NSError {
        NSError(domain: "DeadboltNotificationKeychain", code: Int(status))
    }
}

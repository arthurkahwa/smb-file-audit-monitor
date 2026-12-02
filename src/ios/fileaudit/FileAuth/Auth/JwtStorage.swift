import Foundation
import Security

/// Sicherheitsspeicher im Keychain für JWT-Token.
/// Tokens werden NIE in UserDefaults oder im Dateisystem gespeichert.
enum JwtStorage {
    private static let service = "local.lab.FileAudit.jwt"

    /// Speichert ein JWT im Keychain.
    static func save(_ token: String) {
        let data = token.data(using: .utf8)!
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "jwt",
            kSecValueData as String: data,
        ]
        SecItemDelete(query as CFDictionary)
        guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else {
            debugPrint("Fehler: Token konnte nicht im Keychain gespeichert werden.")
        }
    }

    /// Holt das gespeicherte JWT aus dem Keychain.
    static func load() -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "jwt",
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// Entfernt das gespeicherte JWT aus dem Keychain (Logout).
    static func clear() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "jwt",
        ]
        SecItemDelete(query as CFDictionary)
    }
}

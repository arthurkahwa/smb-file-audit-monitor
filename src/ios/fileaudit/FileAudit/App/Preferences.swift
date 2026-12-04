import Foundation

/// Nicht geheime Einstellungen (UserDefaults). Kennwort und Token liegen nie hier.
/// Die Server-URL kann per MDM (Managed App Configuration, Schlüssel `ServerUrl`) vorgegeben werden;
/// so bleibt die App für Lab und Produktion identisch, nur die Zielumgebung wechselt.
enum Preferences {
    private static let serverURLKey = "serverUrl"
    private static let userNameKey = "lastUserName"
    private static let rememberKey = "rememberUserName"
    private static let managedKey = "com.apple.configuration.managed"

    /// Per MDM vorgegebene Server-URL (hat Vorrang vor der lokalen Eingabe).
    static var managedServerURL: String? {
        let managed = UserDefaults.standard.dictionary(forKey: managedKey)
        let value = (managed?["ServerUrl"] as? String)?.trimmingCharacters(in: .whitespaces)
        return value?.isEmpty == false ? value : nil
    }

    static var serverURL: String {
        get { managedServerURL ?? UserDefaults.standard.string(forKey: serverURLKey) ?? "" }
        set { UserDefaults.standard.set(newValue, forKey: serverURLKey) }
    }

    static var rememberUserName: Bool {
        get { UserDefaults.standard.object(forKey: rememberKey) as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: rememberKey) }
    }

    static var lastUserName: String {
        get { rememberUserName ? UserDefaults.standard.string(forKey: userNameKey) ?? "" : "" }
        set { UserDefaults.standard.set(rememberUserName ? newValue : nil, forKey: userNameKey) }
    }
}

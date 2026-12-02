import Foundation
@preconcurrency import GSS   // If the module isn't found: bridging header with #import <GSS/GSS.h>

struct KerberosTicket: Sendable, Equatable {
    let principal: String
    let expiresAt: Date
}

enum KerberosError: LocalizedError {
    case invalidPrincipal(String)
    case acquireFailed(String)
    case configWriteFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidPrincipal(let p):  "Invalid principal: \(p)"
        case .acquireFailed(let msg):   "Kerberos login failed: \(msg)"
        case .configWriteFailed(let m): "Could not write krb5.conf: \(m)"
        }
    }
}

/// Acquires / looks up / destroys a Kerberos TGT via Apple's GSS framework (Heimdal).
/// The actor serializes all GSS calls, and the GSS credential handle never leaves its isolation.
/// GSS calls block while they talk to the KDC, so each call occupies one cooperative-pool thread
/// until it returns; callers `await` it off the main actor.
actor KerberosAuthenticator {
    private var credential: gss_cred_id_t?

    // MARK: Public API

    /// kinit: user + password -> TGT for user@REALM.
    func signIn(user: String, realm: String, password: String, kdcHost: String?) throws -> KerberosTicket {
        if let kdcHost, !kdcHost.isEmpty {
            try Self.installKrb5Config(realm: realm, kdc: kdcHost)
        }
        signOut()

        let principal = Self.principal(user: user, realm: realm)
        var cfError: Unmanaged<CFError>?

        guard let name = GSSCreateName(principal as CFString, &__gss_c_nt_user_name_oid_desc, &cfError) else {
            throw KerberosError.invalidPrincipal(Self.message(cfError) ?? principal)
        }
        defer { Self.release(name) }

        let attributes = [kGSSICPassword as String: password] as CFDictionary
        var cred: gss_cred_id_t?
        let major = gss_aapl_initial_cred(name, &__gss_krb5_mechanism_oid_desc, attributes, &cred, &cfError)

        guard major == OM_uint32(GSS_S_COMPLETE), let cred else {
            throw KerberosError.acquireFailed(Self.message(cfError) ?? "GSS major status \(major)")
        }
        credential = cred
        return Self.ticket(cred, principal: principal)
    }

    /// SSO path: returns a still-valid cached TGT for user@REALM if one exists (no password needed).
    /// Also installs the KDC config: this runs at launch, so it is the first GSS call in the process.
    func existingTicket(user: String, realm: String, kdcHost: String?) -> KerberosTicket? {
        if let kdcHost, !kdcHost.isEmpty {
            try? Self.installKrb5Config(realm: realm, kdc: kdcHost)
        }
        let principal = Self.principal(user: user, realm: realm)
        guard let name = GSSCreateName(principal as CFString, &__gss_c_nt_user_name_oid_desc, nil) else { return nil }
        defer { Self.release(name) }

        var minor: OM_uint32 = 0
        var cred: gss_cred_id_t?
        let major = gss_acquire_cred(&minor, name, OM_uint32(GSS_C_INDEFINITE), nil,
                                     gss_cred_usage_t(GSS_C_INITIATE), &cred, nil, nil)
        guard major == OM_uint32(GSS_S_COMPLETE), let cred, GSSCredentialGetLifetime(cred) > 0 else {
            if cred != nil { gss_release_cred(&minor, &cred) }
            return nil
        }
        credential = cred
        return Self.ticket(cred, principal: principal)
    }

    /// kdestroy for the current credential.
    func signOut() {
        guard credential != nil else { return }
        var minor: OM_uint32 = 0
        gss_destroy_cred(&minor, &credential)   // removes the ticket from the cache
        credential = nil
    }

    // MARK: Helpers

    private static func principal(user: String, realm: String) -> String {
        "\(user.trimmingCharacters(in: .whitespaces))@\(realm.trimmingCharacters(in: .whitespaces).uppercased())"
    }

    private static func ticket(_ cred: gss_cred_id_t, principal: String) -> KerberosTicket {
        let seconds = GSSCredentialGetLifetime(cred)
        return KerberosTicket(principal: principal, expiresAt: Date().addingTimeInterval(TimeInterval(seconds)))
    }

    private static func release(_ name: gss_name_t) {
        var minor: OM_uint32 = 0
        var n: gss_name_t? = name
        gss_release_name(&minor, &n)
    }

    private static func message(_ error: Unmanaged<CFError>?) -> String? {
        guard let err = error?.takeRetainedValue() else { return nil }
        return (err as Error).localizedDescription
    }

    /// Fallback when DNS SRV discovery of the KDC fails (typical for *.local AD domains on iOS,
    /// because .local is routed to Bonjour/mDNS). Heimdal reads KRB5_CONFIG when its context is
    /// created, so this only takes effect if set before the first GSS call in the process.
    private static func installKrb5Config(realm: String, kdc: String) throws {
        let upper = realm.uppercased(), lower = realm.lowercased()
        let conf = """
        [libdefaults]
            default_realm = \(upper)
            dns_lookup_kdc = false
            dns_lookup_realm = false
        [realms]
            \(upper) = {
                kdc = \(kdc)
            }
        [domain_realm]
            .\(lower) = \(upper)
            \(lower) = \(upper)
        """
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("krb5.conf")
        do { try conf.write(to: url, atomically: true, encoding: .utf8) }
        catch { throw KerberosError.configWriteFailed(error.localizedDescription) }
        setenv("KRB5_CONFIG", url.path, 1)
    }
}

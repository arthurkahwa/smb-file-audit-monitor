namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>Rollen, die aus AD-Gruppen abgeleitet werden (Spec Component 9.3).</summary>
public static class AuthRoles
{
    /// <summary>Vollzugriff (AD-Gruppe standardmäßig <c>FileAuditAdmins</c>).</summary>
    public const string Admin = "FileAuditAdmins";

    /// <summary>Lesender Zugriff auf Audit-Daten (AD-Gruppe standardmäßig <c>SecurityAuditors</c>).</summary>
    public const string Auditor = "SecurityAuditors";
}

/// <summary>Namen der Autorisierungs-Policies.</summary>
public static class AuthPolicies
{
    /// <summary>Nur <see cref="AuthRoles.Admin"/>.</summary>
    public const string AdminOnly = "AdminOnly";

    /// <summary><see cref="AuthRoles.Admin"/> oder <see cref="AuthRoles.Auditor"/>.</summary>
    public const string Auditor = "Auditor";
}

/// <summary>Konfiguration Abschnitt <c>Auth</c>. Keine Geheimnisse, keine festen Domänen- oder Hostwerte im Code.</summary>
public sealed class AuthOptions
{
    /// <summary>Abschnittsname.</summary>
    public const string SectionName = "Auth";

    /// <summary>LDAPS-Anbindung (Spec 4, 9).</summary>
    public LdapOptions Ldap { get; set; } = new();

    /// <summary>Zuordnung AD-Gruppenname (ohne Domänenpräfix) zu Rolle.</summary>
    public GroupOptions Groups { get; set; } = new();

    /// <summary>JWT-Einstellungen.</summary>
    public JwtOptions Jwt { get; set; } = new();

    /// <summary>Windows-Authentifizierung für Browser.</summary>
    public NegotiateOptions Negotiate { get; set; } = new();

    /// <summary>Schutz vor Konten-Sperrung durch Fehlversuche.</summary>
    public ThrottleOptions Throttle { get; set; } = new();

    /// <summary>LDAPS-Einstellungen.</summary>
    public sealed class LdapOptions
    {
        /// <summary>Domänenname (DNS), nie eine feste IP; Verbindung nur per LDAPS.</summary>
        public string Server { get; set; } = "";

        /// <summary>LDAPS-Port.</summary>
        public int Port { get; set; } = 636;

        /// <summary>Such-Basis, z. B. <c>DC=...,DC=...</c>.</summary>
        public string BaseDn { get; set; } = "";

        /// <summary>UPN-Suffix für den Bind (<c>benutzer@suffix</c>).</summary>
        public string UpnSuffix { get; set; } = "";

        /// <summary>Gültigkeit der aufgelösten Gruppen (DN/SID) im Cache in Minuten.</summary>
        public int GroupCacheMinutes { get; set; } = 15;

        /// <summary>Sekunden, in denen ein fehlgeschlagener Gruppenabruf nicht wiederholt wird (Negativ-Cache gegen DC-Timeouts pro Request).</summary>
        public int GroupFailureCacheSeconds { get; set; } = 30;

        /// <summary>Secret-Name des Dienstkontos für Refresh-Abfragen (Benutzername).</summary>
        public string BindUserSecret { get; set; } = "LdapBindUser";

        /// <summary>Secret-Name des Dienstkonto-Passworts.</summary>
        public string BindPasswordSecret { get; set; } = "LdapBindPassword";
    }

    /// <summary>Gruppennamen.</summary>
    public sealed class GroupOptions
    {
        /// <summary>AD-Gruppe für <see cref="AuthRoles.Admin"/>.</summary>
        public string Admins { get; set; } = AuthRoles.Admin;

        /// <summary>AD-Gruppe für <see cref="AuthRoles.Auditor"/>.</summary>
        public string Auditors { get; set; } = AuthRoles.Auditor;
    }

    /// <summary>JWT-Einstellungen.</summary>
    public sealed class JwtOptions
    {
        /// <summary>Aussteller.</summary>
        public string Issuer { get; set; } = "SmbFileAuditMonitor";

        /// <summary>Zielgruppe.</summary>
        public string Audience { get; set; } = "SmbFileAuditMonitor.Api";

        /// <summary>Lebensdauer in Minuten (Standard 8 h).</summary>
        public int LifetimeMinutes { get; set; } = 480;

        /// <summary>Maximale Gesamtdauer einer Sitzung inklusive Refresh in Stunden.</summary>
        public int MaxSessionHours { get; set; } = 12;

        /// <summary>Secret-Name des aktuellen Signaturschlüssels (HS256, mindestens 32 Byte).</summary>
        public string SigningKeySecret { get; set; } = "JwtSigningKey";

        /// <summary>Secret-Name des vorherigen Schlüssels für Schlüsselwechsel (nur Validierung).</summary>
        public string PreviousSigningKeySecret { get; set; } = "JwtSigningKey.Previous";

        /// <summary>Sekunden, die gelesene Signaturschlüssel im Speicher bleiben (ein Schlüsselwechsel wirkt spätestens danach).</summary>
        public int KeyCacheSeconds { get; set; } = 60;
    }

    /// <summary>Negotiate-Einstellungen.</summary>
    public sealed class NegotiateOptions
    {
        /// <summary>Aktiviert Negotiate und schützt die Razor-Seiten.</summary>
        public bool Enabled { get; set; } = true;
    }

    /// <summary>Drosselung je Konto.</summary>
    public sealed class ThrottleOptions
    {
        /// <summary>Fehlversuche je Fenster, danach 429 ohne LDAP-Aufruf.</summary>
        public int MaxFailures { get; set; } = 5;

        /// <summary>Fensterlänge in Minuten.</summary>
        public int WindowMinutes { get; set; } = 15;
    }
}

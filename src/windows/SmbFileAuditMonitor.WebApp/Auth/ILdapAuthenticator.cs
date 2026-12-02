namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>Ein per LDAP geprüfter Benutzer.</summary>
/// <param name="UserName">sAMAccountName.</param>
/// <param name="DisplayName">Anzeigename.</param>
/// <param name="Roles">Bereits im Verzeichnis geprüfte App-Rollen (<see cref="AuthRoles"/>); leer = keine Berechtigung.</param>
public sealed record LdapUser(string UserName, string DisplayName, IReadOnlyList<string> Roles);

/// <summary>AD-Zugriff für den JWT-Login (Windows-unabhängig, damit auf dem Mac testbar).</summary>
public interface ILdapAuthenticator
{
    /// <summary>Prüft Benutzer und Passwort per LDAPS-Bind; <c>null</c> bei ungültigen Zugangsdaten.</summary>
    Task<LdapUser?> AuthenticateAsync(string userName, string password, CancellationToken cancellationToken);

    /// <summary>Liest Benutzer und Gruppen ohne Passwort (Dienstkonto-Bind); <c>null</c>, wenn nicht vorhanden.</summary>
    Task<LdapUser?> LookupAsync(string userName, CancellationToken cancellationToken);
}

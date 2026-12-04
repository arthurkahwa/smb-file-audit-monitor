using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net;
using System.Text;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>Gemeinsame LDAPS-Verbindung (nur TLS, Domänenname aus der Konfiguration).</summary>
internal static class LdapConnector
{
    private const int InvalidCredentials = 49;

    public static LdapConnection Connect(AuthOptions.LdapOptions ldap)
    {
        if (string.IsNullOrWhiteSpace(ldap.Server))
        {
            throw new InvalidOperationException("Auth:Ldap:Server ist nicht konfiguriert.");
        }

        var connection = new LdapConnection(new LdapDirectoryIdentifier(ldap.Server, ldap.Port, fullyQualifiedDnsHostName: false, connectionless: false))
        {
            AuthType = AuthType.Basic,
            Timeout = TimeSpan.FromSeconds(10),
        };
        connection.SessionOptions.ProtocolVersion = 3;
        connection.SessionOptions.SecureSocketLayer = true;
        return connection;
    }

    public static LdapConnection ConnectAsService(AuthOptions.LdapOptions ldap, ISecretStore secrets)
    {
        var bind = LdapServiceBind.Resolve(ldap, secrets);
        var connection = Connect(ldap);
        try
        {
            connection.AuthType = bind.AuthType;
            if (bind.Credential is not null)
            {
                connection.Credential = bind.Credential;
            }

            connection.Bind();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    public static bool IsInvalidCredentials(LdapException ex) => ex.ErrorCode == InvalidCredentials;
}

/// <summary>
/// Art des Dienst-Binds für LDAP-Abfragen (Gruppen, Benutzer-Lookup). Sind beide Bind-Geheimnisse vorhanden, bindet die
/// Web-App einfach mit ihnen; fehlen beide, bindet sie über Negotiate als eigenes Prozesskonto (App-Pool-gMSA, kein
/// Kennwort, #37). Nur eines der beiden ist ein Konfigurationsfehler.
/// </summary>
/// <param name="AuthType">Bind-Verfahren.</param>
/// <param name="Credential">Anmeldedaten beim einfachen Bind, sonst <c>null</c> (Prozesskonto).</param>
public sealed record LdapServiceBind(AuthType AuthType, NetworkCredential? Credential)
{
    /// <summary>Bestimmt den Dienst-Bind aus dem Secret-Store.</summary>
    /// <exception cref="InvalidOperationException">Nur eines der beiden Bind-Geheimnisse ist vorhanden.</exception>
    public static LdapServiceBind Resolve(AuthOptions.LdapOptions ldap, ISecretStore secrets)
    {
        ArgumentNullException.ThrowIfNull(ldap);
        ArgumentNullException.ThrowIfNull(secrets);
        var user = secrets.Get(ldap.BindUserSecret);
        var password = secrets.Get(ldap.BindPasswordSecret);
        if (user is null && password is null)
        {
            return new LdapServiceBind(AuthType.Negotiate, null);
        }

        if (user is null || password is null)
        {
            var missing = user is null ? ldap.BindUserSecret : ldap.BindPasswordSecret;
            throw new InvalidOperationException($"Geheimnis '{missing}' fehlt im Secret-Store (beide Bind-Geheimnisse oder keines).");
        }

        return new LdapServiceBind(AuthType.Basic, new NetworkCredential(Encoding.UTF8.GetString(user), Encoding.UTF8.GetString(password)));
    }
}

/// <summary>
/// Echte LDAPS-Anbindung über <c>System.DirectoryServices.Protocols</c> (plattformunabhängig).
/// Nach dem Bind wird der tatsächlich authentifizierte Eintrag über den UPN gesucht und muss denselben
/// sAMAccountName tragen wie der eingegebene Name. Deaktivierte, gesperrte und abgelaufene Konten werden abgelehnt.
/// Rollen entstehen nur aus <c>memberOf</c>-DNs, die den im AD eindeutig aufgelösten Gruppen entsprechen
/// (siehe <see cref="IRoleGroupDirectory"/>); mehrdeutig oder unauflösbar heißt keine Rolle.
/// Nur direkte Mitgliedschaften werden ausgewertet.
/// </summary>
public sealed class LdapsAuthenticator(
    IOptions<AuthOptions> options,
    ISecretStore secrets,
    IRoleGroupDirectory groups,
    TimeProvider time) : ILdapAuthenticator
{
    private readonly AuthOptions.LdapOptions _ldap = options.Value.Ldap;

    /// <inheritdoc />
    public async Task<LdapUser?> AuthenticateAsync(string userName, string password, CancellationToken cancellationToken)
    {
        if (!LdapText.IsValidUserName(userName) || string.IsNullOrEmpty(password))
        {
            return null;
        }

        var found = await Task.Run(() =>
        {
            using var connection = LdapConnector.Connect(_ldap);
            connection.Credential = new NetworkCredential($"{userName}@{_ldap.UpnSuffix}", password);
            try
            {
                connection.Bind();
            }
            catch (LdapException ex) when (LdapConnector.IsInvalidCredentials(ex))
            {
                return null;
            }

            return Find(connection, userName);
        }, cancellationToken).ConfigureAwait(false);
        return await ToUserAsync(found, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<LdapUser?> LookupAsync(string userName, CancellationToken cancellationToken)
    {
        if (!LdapText.IsValidUserName(userName))
        {
            return null;
        }

        var found = await Task.Run(() =>
        {
            using var connection = LdapConnector.ConnectAsService(_ldap, secrets);
            return Find(connection, userName);
        }, cancellationToken).ConfigureAwait(false);
        return await ToUserAsync(found, cancellationToken).ConfigureAwait(false);
    }

    private async Task<LdapUser?> ToUserAsync((string UserName, string DisplayName, List<string> MemberOf)? found, CancellationToken ct)
    {
        if (found is not { } f)
        {
            return null;
        }

        var resolved = await groups.ResolveAsync(ct).ConfigureAwait(false);
        return new LdapUser(f.UserName, f.DisplayName, RoleGroupMatcher.RolesFromDns(f.MemberOf, resolved));
    }

    private (string UserName, string DisplayName, List<string> MemberOf)? Find(LdapConnection connection, string userName)
    {
        var upn = $"{userName}@{_ldap.UpnSuffix}";
        var request = new SearchRequest(
            _ldap.BaseDn,
            $"(&(objectCategory=person)(objectClass=user)(userPrincipalName={LdapText.EscapeFilter(upn)})(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
            SearchScope.Subtree,
            "sAMAccountName", "displayName", "memberOf", "userAccountControl", "msDS-User-Account-Control-Computed", "accountExpires");
        var response = (SearchResponse)connection.SendRequest(request);
        if (response.Entries.Count != 1)
        {
            return null;
        }

        var entry = response.Entries[0];
        var sam = First(entry, "sAMAccountName");
        if (!LdapAccountCheck.IsUsable(
                userName,
                sam,
                (int)Number(entry, "userAccountControl"),
                (int)Number(entry, "msDS-User-Account-Control-Computed"),
                Number(entry, "accountExpires"),
                time.GetUtcNow()))
        {
            return null;
        }

        var memberOf = entry.Attributes["memberOf"]?.GetValues(typeof(string)).Cast<string>().ToList() ?? [];
        return (sam!, First(entry, "displayName") ?? sam!, memberOf);
    }

    private static string? First(SearchResultEntry entry, string attribute) =>
        entry.Attributes.Contains(attribute) && entry.Attributes[attribute].Count > 0 ? entry.Attributes[attribute][0] as string : null;

    private static long Number(SearchResultEntry entry, string attribute) =>
        long.TryParse(First(entry, attribute), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : 0;
}

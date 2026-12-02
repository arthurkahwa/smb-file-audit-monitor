using System.Text.RegularExpressions;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>Eine per Verzeichnis eindeutig aufgelöste Sicherheitsgruppe.</summary>
/// <param name="Dn">Vollständiger Distinguished Name.</param>
/// <param name="Sid">objectSid in der Textform <c>S-1-5-...</c>.</param>
public sealed record RoleGroup(string Dn, string Sid);

/// <summary>Aufgelöste Gruppen für die Rollen; <c>null</c> bedeutet nicht oder nicht eindeutig gefunden (fail closed).</summary>
public sealed record ResolvedGroups(RoleGroup? Admin, RoleGroup? Auditor);

/// <summary>Löst die konfigurierten Gruppennamen im AD zu DN und SID auf (gecacht).</summary>
public interface IRoleGroupDirectory
{
    /// <summary>Liefert die aufgelösten Gruppen; Fehler und Mehrdeutigkeit ergeben <c>null</c>-Einträge.</summary>
    Task<ResolvedGroups> ResolveAsync(CancellationToken cancellationToken);
}

/// <summary>Vergleicht Gruppenmitgliedschaften nur gegen aufgelöste DNs und SIDs, nie gegen unqualifizierte Namen.</summary>
public static partial class RoleGroupMatcher
{
    /// <summary>Rollen aus den <c>memberOf</c>-DNs eines Benutzers.</summary>
    public static IReadOnlyList<string> RolesFromDns(IEnumerable<string> memberOf, ResolvedGroups groups)
    {
        ArgumentNullException.ThrowIfNull(memberOf);
        ArgumentNullException.ThrowIfNull(groups);
        var normalized = new HashSet<string>(memberOf.Select(NormalizeDn), StringComparer.Ordinal);
        return Collect(groups, g => normalized.Contains(NormalizeDn(g.Dn)));
    }

    /// <summary>Rollen aus den Gruppen-SIDs einer Windows-Anmeldung.</summary>
    public static IReadOnlyList<string> RolesFromSids(IEnumerable<string> sids, ResolvedGroups groups)
    {
        ArgumentNullException.ThrowIfNull(sids);
        ArgumentNullException.ThrowIfNull(groups);
        var set = new HashSet<string>(sids, StringComparer.OrdinalIgnoreCase);
        return Collect(groups, g => set.Contains(g.Sid));
    }

    /// <summary>Normalisiert einen DN: Kleinschreibung, keine Leerzeichen um Komma und Gleichheitszeichen.</summary>
    public static string NormalizeDn(string dn) => DnSpaces().Replace(dn.Trim(), "$1").ToLowerInvariant();

    /// <summary>Wandelt eine binäre objectSid plattformunabhängig in die Textform <c>S-1-...</c>.</summary>
    public static string SidToString(byte[] sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        if (sid.Length < 8 || sid.Length != 8 + (4 * sid[1]))
        {
            throw new ArgumentException("Ungültige SID.", nameof(sid));
        }

        ulong authority = 0;
        for (var i = 2; i < 8; i++)
        {
            authority = (authority << 8) | sid[i];
        }

        var sb = new System.Text.StringBuilder().Append("S-").Append(sid[0]).Append('-').Append(authority);
        for (var i = 0; i < sid[1]; i++)
        {
            sb.Append('-').Append(BitConverter.ToUInt32(sid, 8 + (4 * i)));
        }

        return sb.ToString();
    }

    private static List<string> Collect(ResolvedGroups groups, Func<RoleGroup, bool> isMember)
    {
        var roles = new List<string>();
        if (groups.Admin is { } a && isMember(a))
        {
            roles.Add(AuthRoles.Admin);
        }

        if (groups.Auditor is { } u && isMember(u))
        {
            roles.Add(AuthRoles.Auditor);
        }

        return roles;
    }

    [GeneratedRegex(@"\s*([,=])\s*")]
    private static partial Regex DnSpaces();
}

/// <summary>Prüft Kontoattribute aus dem AD (deaktiviert, gesperrt, abgelaufen, falsche Identität).</summary>
public static class LdapAccountCheck
{
    private const int AccountDisabled = 0x2;
    private const int LockedOut = 0x10;

    /// <summary>Ist das Konto für eine Anmeldung zulässig?</summary>
    /// <param name="submittedUserName">Eingegebener Benutzername.</param>
    /// <param name="samAccountName">sAMAccountName des tatsächlich gefundenen Eintrags.</param>
    /// <param name="userAccountControl">userAccountControl.</param>
    /// <param name="computedUserAccountControl">msDS-User-Account-Control-Computed (Bit 0x10 = gesperrt).</param>
    /// <param name="accountExpires">accountExpires als FILETIME; 0 oder Int64.MaxValue = nie.</param>
    /// <param name="now">Aktuelle Zeit.</param>
    public static bool IsUsable(
        string submittedUserName,
        string? samAccountName,
        int userAccountControl,
        int computedUserAccountControl,
        long accountExpires,
        DateTimeOffset now)
    {
        if (samAccountName is null || !string.Equals(samAccountName, submittedUserName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if ((userAccountControl & AccountDisabled) != 0 || (computedUserAccountControl & LockedOut) != 0)
        {
            return false;
        }

        return accountExpires is 0 or long.MaxValue || accountExpires > now.ToFileTime();
    }
}

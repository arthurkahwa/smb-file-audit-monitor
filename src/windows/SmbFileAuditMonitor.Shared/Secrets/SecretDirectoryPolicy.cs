using System.Text.RegularExpressions;

namespace SmbFileAuditMonitor.Shared.Secrets;

/// <summary>Ein Zugriffseintrag einer Verzeichnis-ACL als reine Daten (SID statt Kontoname).</summary>
/// <param name="Sid">SID des Kontos.</param>
/// <param name="IsAllow"><c>true</c> für erlaubende, <c>false</c> für verweigernde Einträge.</param>
/// <param name="IsInherited">Ob der Eintrag geerbt ist.</param>
/// <param name="AccessMask">Rohe Zugriffsmaske des Eintrags (Standard Vollzugriff: im Zweifel schreibend).</param>
public sealed record SecretAce(string Sid, bool IsAllow, bool IsInherited, int AccessMask = SecretAccessMask.FullControl)
{
    /// <summary>Ob der Eintrag mehr als reines Lesen/Ausführen gewährt (fail-closed, siehe <see cref="SecretAccessMask"/>).</summary>
    public bool GrantsWrite => SecretAccessMask.GrantsWrite(AccessMask);
}

/// <summary>
/// Klassifikation roher ACE-Zugriffsmasken, <b>fail-closed</b>: nur ausdrücklich bekannte Lese-, Ausführ- und
/// Synchronisierungsbits gelten als lesend. Unbekannte, reservierte und generische Schreib-/Vollzugriffsbits
/// (<c>GENERIC_ALL</c>, <c>GENERIC_WRITE</c>, <c>MAXIMUM_ALLOWED</c>, <c>ACCESS_SYSTEM_SECURITY</c>) zählen als Schreibzugriff.
/// </summary>
public static class SecretAccessMask
{
    /// <summary><c>FILE_ALL_ACCESS</c>.</summary>
    public const int FullControl = 0x1F01FF;

    private const int GenericRead = unchecked((int)0x80000000);
    private const int GenericExecute = 0x20000000;

    // FILE_READ_DATA | FILE_READ_EA | FILE_EXECUTE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE
    private const int KnownReadOnlyMask = 0x1 | 0x8 | 0x20 | 0x80 | 0x20000 | 0x100000;

    /// <summary>Ob die Maske mehr als lesen/ausführen gewährt.</summary>
    public static bool GrantsWrite(int mask)
    {
        // GENERIC_READ und GENERIC_EXECUTE bilden ausschließlich auf die bekannten Lese-/Ausführbits ab
        var specific = mask & ~(GenericRead | GenericExecute);
        return (specific & ~KnownReadOnlyMask) != 0;
    }
}

/// <summary>Abbild der ACL des Secret-Verzeichnisses für die plattformneutrale Prüfung.</summary>
/// <param name="OwnerSid">SID des Besitzers.</param>
/// <param name="AccessRulesProtected">Ob die Vererbung von übergeordneten Ordnern abgeschaltet ist.</param>
/// <param name="Aces">Alle Zugriffseinträge.</param>
public sealed record SecretDirectoryAcl(string? OwnerSid, bool AccessRulesProtected, IReadOnlyList<SecretAce> Aces);

/// <summary>
/// Richtlinie für das Secret-Verzeichnis: Vollzugriff nur für SYSTEM, lokale Administratoren und das Dienstkonto,
/// Besitzer SYSTEM oder Administratoren, Vererbung abgeschaltet. Die Windows-Anbindung (<c>DirectorySecurity</c>)
/// liegt im WatcherService; hier steht nur die prüfbare Entscheidungslogik.
/// </summary>
public sealed partial class SecretDirectoryPolicy
{
    /// <summary>SID von NT AUTHORITY\SYSTEM.</summary>
    public const string SystemSid = "S-1-5-18";

    /// <summary>SID von BUILTIN\Administrators.</summary>
    public const string AdministratorsSid = "S-1-5-32-544";

    /// <summary>Erzeugt die Richtlinie.</summary>
    /// <param name="serviceAccountSid">SID des Dienstkontos (SID-Form, kein Kontoname).</param>
    /// <exception cref="ArgumentException">Keine gültige SID.</exception>
    public SecretDirectoryPolicy(string serviceAccountSid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceAccountSid);
        if (!SidPattern().IsMatch(serviceAccountSid))
            throw new ArgumentException("Dienstkonto muss als SID angegeben werden (S-1-…).", nameof(serviceAccountSid));

        List<string> allowed = [SystemSid, AdministratorsSid];
        if (!allowed.Contains(serviceAccountSid, StringComparer.OrdinalIgnoreCase))
            allowed.Add(serviceAccountSid);
        AllowedSids = allowed;
    }

    /// <summary>Konten mit Zugriff auf das Verzeichnis.</summary>
    public IReadOnlyList<string> AllowedSids { get; }

    /// <summary>Liefert alle Verstöße (deutsch); leer, wenn die ACL der Richtlinie entspricht.</summary>
    public IReadOnlyList<string> Validate(SecretDirectoryAcl acl)
    {
        ArgumentNullException.ThrowIfNull(acl);
        List<string> violations = [];

        if (acl.OwnerSid is not (SystemSid or AdministratorsSid))
            violations.Add($"Besitzer ist {acl.OwnerSid ?? "unbekannt"}, erwartet SYSTEM oder Administratoren.");
        if (!acl.AccessRulesProtected)
            violations.Add("Vererbung ist nicht abgeschaltet.");
        foreach (var ace in acl.Aces.Where(a => a.IsAllow && !AllowedSids.Contains(a.Sid, StringComparer.OrdinalIgnoreCase)))
            violations.Add($"Unzulässiger Zugriff für {ace.Sid}{(ace.IsInherited ? " (geerbt)" : string.Empty)}.");
        return violations;
    }

    /// <summary>Wirft <see cref="InvalidOperationException"/> mit deutscher Meldung bei Verstößen.</summary>
    public void ThrowIfInvalid(SecretDirectoryAcl acl, string directory)
    {
        var violations = Validate(acl);
        if (violations.Count > 0)
            throw new InvalidOperationException(
                $"Secret-Verzeichnis „{directory}“ ist nicht ausreichend geschützt und wird nicht verwendet: {string.Join(" ", violations)}");
    }

    /// <summary>Prüft ein Glied der Pfadkette gemäß seiner Rolle; Meldungen enthalten den Pfad.</summary>
    public IReadOnlyList<string> ValidateNode(SecretPathNode node, SecretPathRole role)
    {
        ArgumentNullException.ThrowIfNull(node);
        List<string> violations = [];

        if (node.IsReparsePoint)
            violations.Add($"„{node.Path}“ ist ein Reparse-Point (Symlink/Junction).");

        if (role == SecretPathRole.Leaf)
        {
            violations.AddRange(Validate(node.Acl).Select(v => $"„{node.Path}“: {v}"));
            return violations;
        }

        if (node.Acl.OwnerSid is not (SystemSid or AdministratorsSid))
            violations.Add($"Besitzer von „{node.Path}“ ist {node.Acl.OwnerSid ?? "unbekannt"}, erwartet SYSTEM oder Administratoren.");
        if (role == SecretPathRole.Intermediate)
        {
            foreach (var ace in node.Acl.Aces.Where(a => a.IsAllow && a.GrantsWrite && !AllowedSids.Contains(a.Sid, StringComparer.OrdinalIgnoreCase)))
                violations.Add($"Unzulässiger Schreibzugriff für {ace.Sid} auf „{node.Path}“.");
        }
        return violations;
    }

    /// <summary>Prüft die Kette von der Wurzel (erstes Glied) bis zum Secret-Verzeichnis (letztes Glied).</summary>
    /// <exception cref="ArgumentException">Leere Kette.</exception>
    public IReadOnlyList<string> ValidateChain(IReadOnlyList<SecretPathNode> chain)
    {
        ArgumentNullException.ThrowIfNull(chain);
        if (chain.Count == 0)
            throw new ArgumentException("Die Pfadkette darf nicht leer sein.", nameof(chain));
        return [.. chain.SelectMany((node, i) =>
            ValidateNode(node, i == 0 && chain.Count > 1 ? SecretPathRole.Root : i == chain.Count - 1 ? SecretPathRole.Leaf : SecretPathRole.Intermediate))];
    }

    /// <summary>Wirft <see cref="InvalidOperationException"/> mit deutscher Meldung, wenn die Kette Verstöße enthält.</summary>
    public void ThrowIfInvalidChain(IReadOnlyList<SecretPathNode> chain)
    {
        var violations = ValidateChain(chain);
        if (violations.Count > 0)
            throw Refusal(chain[^1].Path, violations);
    }

    /// <summary>Wirft <see cref="InvalidOperationException"/>, wenn das Glied seiner Rolle nicht genügt.</summary>
    /// <param name="node">Geprüftes Glied.</param>
    /// <param name="role">Rolle in der Kette.</param>
    /// <param name="secretDirectory">Das Secret-Verzeichnis (für die Meldung).</param>
    public void ThrowIfInvalidNode(SecretPathNode node, SecretPathRole role, string secretDirectory)
    {
        var violations = ValidateNode(node, role);
        if (violations.Count > 0)
            throw Refusal(secretDirectory, violations);
    }

    private static InvalidOperationException Refusal(string directory, IReadOnlyList<string> violations) =>
        new($"Secret-Verzeichnis „{directory}“ ist nicht ausreichend geschützt und wird nicht verwendet: {string.Join(" ", violations)}");

    [GeneratedRegex(@"^S-1-\d+(-\d+)+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SidPattern();
}

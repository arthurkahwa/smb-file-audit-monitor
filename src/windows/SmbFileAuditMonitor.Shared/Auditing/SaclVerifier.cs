using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Auditing;

/// <summary>Ergebnis der Prüfung einer Freigabe; Felder entsprechen <c>dbo.AuditConfigCheckRecords</c>.</summary>
/// <param name="ShareId">Id der Freigabe.</param>
/// <param name="AuditPolicyOk">„File System“ ist für Erfolg aktiviert.</param>
/// <param name="SaclPresent">Der Ordner hat die verlangten Überwachungseinträge, vererbt an Kinder.</param>
/// <param name="Reachable">Der lokale Ordner war erreichbar.</param>
/// <param name="FileShareAuditPolicyOk">
/// „File Share“ für Erfolg aktiviert; <c>null</c> = Server nicht markiert (nicht anwendbar, nie <c>false</c>).
/// </param>
/// <param name="Detail">Kurzbeschreibung (deutsch) ohne Identitäten, höchstens <see cref="MaxDetailLength"/> Zeichen.</param>
public sealed record SaclCheckResult(
    int ShareId,
    bool AuditPolicyOk,
    bool SaclPresent,
    bool Reachable,
    bool? FileShareAuditPolicyOk,
    string Detail)
{
    /// <summary>Längster zulässiger <see cref="Detail"/>.</summary>
    public const int MaxDetailLength = 1000;

    /// <summary>Alles ist belegt in Ordnung (<c>FileShareAuditPolicyOk</c> darf <c>null</c> sein, nicht <c>false</c>).</summary>
    public bool IsHealthy => AuditPolicyOk && SaclPresent && Reachable && FileShareAuditPolicyOk != false;
}

/// <summary>Prüft Audit-Policy und SACL einer Freigabe (Spec 3b.5, 3b.13).</summary>
public interface ISaclVerifier
{
    /// <summary>
    /// Prüft die Freigabe. Wirft außer bei Abbruch nie: jede Unsicherheit ergibt ein „nicht in Ordnung“-Ergebnis.
    /// </summary>
    Task<SaclCheckResult> VerifyAsync(MonitoredShareConfig share, CancellationToken ct);
}

/// <summary>Optionen der Prüfung.</summary>
/// <param name="CheckFileShareAuditPolicy">
/// Hosting-Server ist für <c>EnableFileShareAuditing</c> markiert; nur dann wird „File Share“ geprüft.
/// </param>
public sealed record SaclVerifierOptions(bool CheckFileShareAuditPolicy);

/// <summary>
/// Standardprüfung: Policy über <see cref="IAuditPolicyReader"/>, SACL über <see cref="ISaclReader"/>.
/// Fail closed: nicht lesbar, nicht auswertbar oder zu groß gilt als nicht konfiguriert.
/// </summary>
public sealed class SaclVerifier(IAuditPolicyReader policy, ISaclReader sacl, SaclVerifierOptions options) : ISaclVerifier
{
    /// <summary>Obergrenze der ausgewerteten Einträge; eine realistische SACL hat nur eine Handvoll.</summary>
    public const int MaxRules = 1024;

    /// <inheritdoc />
    public async Task<SaclCheckResult> VerifyAsync(MonitoredShareConfig share, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(share);
        var problems = new List<string>();

        var policyOk = await CheckPolicyAsync(AuditSubcategory.FileSystem, "File System", problems, ct).ConfigureAwait(false);
        bool? fileShareOk = options.CheckFileShareAuditPolicy
            ? await CheckPolicyAsync(AuditSubcategory.FileShare, "File Share", problems, ct).ConfigureAwait(false)
            : null;

        var (reachable, saclPresent) = await CheckSaclAsync(share, problems, ct).ConfigureAwait(false);

        var detail = problems.Count == 0
            ? "Audit-Policy und SACL sind in Ordnung."
            : string.Join(" ", problems);
        if (detail.Length > SaclCheckResult.MaxDetailLength)
            detail = detail[..SaclCheckResult.MaxDetailLength];

        return new SaclCheckResult(share.ShareId, policyOk, saclPresent, reachable, fileShareOk, detail);
    }

    private async Task<bool> CheckPolicyAsync(
        AuditSubcategory subcategory, string label, List<string> problems, CancellationToken ct)
    {
        AuditPolicyReading reading;
        try
        {
            reading = await policy.ReadAsync(subcategory, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            problems.Add($"Audit-Policy „{label}“ nicht lesbar ({ex.GetType().Name}).");
            return false;
        }

        if (reading.SuccessAudited)
            return true;
        problems.Add(reading.Error is { } error
            ? $"Audit-Policy „{label}“ nicht prüfbar: {error}"
            : $"Audit-Policy „{label}“ ist für Erfolg nicht aktiviert.");
        return false;
    }

    private async Task<(bool Reachable, bool SaclPresent)> CheckSaclAsync(
        MonitoredShareConfig share, List<string> problems, CancellationToken ct)
    {
        if (!share.IsMonitored)
        {
            problems.Add("Lokaler Pfad der Freigabe ist nicht aufgelöst; SACL nicht prüfbar.");
            return (false, false);
        }

        SaclReadResult read;
        try
        {
            read = await sacl.ReadAsync(share.LocalPath!, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            problems.Add($"SACL nicht lesbar ({ex.GetType().Name}).");
            return (true, false);
        }

        switch (read.Status)
        {
            case SaclReadStatus.Ok:
                break;
            case SaclReadStatus.Unreachable:
                problems.Add("Ordner der Freigabe ist nicht erreichbar." + Suffix(read.Detail));
                return (false, false);
            default:
                problems.Add("SACL nicht lesbar." + Suffix(read.Detail));
                return (true, false);
        }

        if (read.Rules.Count > MaxRules)
        {
            problems.Add("SACL enthält unplausibel viele Einträge und wird nicht ausgewertet.");
            return (true, false);
        }

        return (true, Evaluate(read.Rules, SaclRequirements.RequiredFor(share), problems));
    }

    private static string Suffix(string? detail) => string.IsNullOrWhiteSpace(detail) ? string.Empty : " " + detail;

    private static bool Evaluate(IReadOnlyList<SaclAuditRule> rules, uint required, List<string> problems)
    {
        uint folderMask = 0;
        uint childrenMask = 0;
        uint subfolderMask = 0;
        var relevant = 0;

        foreach (var rule in rules)
        {
            if (!rule.Success || !IsEveryoneOrAuthenticatedUsers(rule.PrincipalSid))
                continue;
            relevant++;
            var mask = (rule.AccessMask & SaclRequirements.GenericAll) != 0 ? uint.MaxValue : rule.AccessMask;
            if (!rule.InheritOnly)
                folderMask |= mask;
            if (rule.ContainerInherit && rule.ObjectInherit && !rule.NoPropagateInherit)
                childrenMask |= mask;
            if (rule.ContainerInherit && !rule.NoPropagateInherit)
                subfolderMask |= mask;
        }

        if (relevant == 0)
        {
            problems.Add("SACL enthält keinen Erfolgs-Überwachungseintrag für „Jeder“ oder „Authentifizierte Benutzer“.");
            return false;
        }

        var ok = true;
        if ((folderMask & required) != required)
        {
            problems.Add($"SACL deckt die verlangten Rechte für den Ordner selbst nicht ab (fehlend: 0x{required & ~folderMask:X}).");
            ok = false;
        }

        if ((childrenMask & required) != required)
        {
            problems.Add($"SACL deckt die verlangten Rechte nicht für Unterordner und Dateien ab (Vererbung; fehlend: 0x{required & ~childrenMask:X}).");
            ok = false;
        }

        if ((subfolderMask & SaclRequirements.DirectoryListMask) == 0)
        {
            problems.Add("SACL überwacht ListDirectory auf Unterordnern nicht (ContainerInherit); Ordner-Anlagen bleiben ohne Benutzer (#57).");
            ok = false;
        }

        return ok;
    }

    private static bool IsEveryoneOrAuthenticatedUsers(string sid) =>
        string.Equals(sid, SaclRequirements.EveryoneSid, StringComparison.OrdinalIgnoreCase)
        || string.Equals(sid, SaclRequirements.AuthenticatedUsersSid, StringComparison.OrdinalIgnoreCase);
}

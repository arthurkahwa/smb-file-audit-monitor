using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Auditing;

/// <summary>Anforderungen an die Überwachungseinträge (SACL) einer Freigabe (GPO_AUDIT_CONFIGURATION 2.2).</summary>
public static class SaclRequirements
{
    /// <summary>
    /// Schreiben (WriteData/CreateFiles 0x2, AppendData 0x4), WriteExtendedAttributes 0x10, DeleteSubdirectoriesAndFiles 0x40,
    /// WriteAttributes 0x100, Delete 0x10000, ChangePermissions 0x40000, TakeOwnership 0x80000.
    /// </summary>
    public const uint WriteAndDeleteMask = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000;

    /// <summary>ReadData; nur bei <c>EnableReadAuditing</c> zusätzlich verlangt.</summary>
    public const uint ReadDataMask = 0x1;

    /// <summary>
    /// ListDirectory (= ReadData) auf allen Ordnern, vererbt nur an Unterordner (ContainerInherit; #57, Option C):
    /// <c>mkdir</c> öffnet den neuen Ordner nur mit Lesezugriff, erst dieser Eintrag liefert den Benutzer der Anlage.
    /// </summary>
    public const uint DirectoryListMask = 0x1;

    /// <summary>GENERIC_ALL; deckt alle spezifischen Rechte ab.</summary>
    public const uint GenericAll = 0x10000000;

    /// <summary>Well-known SID „Jeder“ (sprachunabhängig, in allen Domänen gleich).</summary>
    public const string EveryoneSid = "S-1-1-0";

    /// <summary>Well-known SID „Authentifizierte Benutzer“ (sprachunabhängig, in allen Domänen gleich).</summary>
    public const string AuthenticatedUsersSid = "S-1-5-11";

    /// <summary>Verlangte Rechte für die Freigabe.</summary>
    public static uint RequiredFor(MonitoredShareConfig share)
    {
        ArgumentNullException.ThrowIfNull(share);
        return share.EnableReadAuditing ? WriteAndDeleteMask | ReadDataMask : WriteAndDeleteMask;
    }
}

/// <summary>
/// Ein Überwachungseintrag eines Ordners als reine Daten (kein Typ aus <c>System.Security</c>, damit die Auswertung
/// auf allen Plattformen testbar ist).
/// </summary>
/// <param name="PrincipalSid">SID des überwachten Prinzipals; nie in Logs oder Datensätze schreiben.</param>
/// <param name="AccessMask">Überwachte Rechte (<c>FileSystemRights</c> als Bitmaske).</param>
/// <param name="Success">Erfolgreiche Zugriffe werden protokolliert.</param>
/// <param name="Failure">Fehlgeschlagene Zugriffe werden protokolliert.</param>
/// <param name="InheritOnly">Gilt nur für Kindobjekte, nicht für den Ordner selbst.</param>
/// <param name="ContainerInherit">Wird an Unterordner vererbt.</param>
/// <param name="ObjectInherit">Wird an Dateien vererbt.</param>
/// <param name="NoPropagateInherit">Wird nur an die direkten Kinder vererbt, nicht weiter.</param>
public sealed record SaclAuditRule(
    string PrincipalSid,
    uint AccessMask,
    bool Success,
    bool Failure,
    bool InheritOnly,
    bool ContainerInherit,
    bool ObjectInherit,
    bool NoPropagateInherit);

/// <summary>Ausgang des Lesens einer SACL.</summary>
public enum SaclReadStatus
{
    /// <summary>Gelesen.</summary>
    Ok,

    /// <summary>Ordner nicht vorhanden oder nicht erreichbar.</summary>
    Unreachable,

    /// <summary>Ordner erreichbar, SACL aber nicht lesbar (z. B. fehlendes <c>SeSecurityPrivilege</c>).</summary>
    Failed,
}

/// <summary>Ergebnis von <see cref="ISaclReader"/>.</summary>
public sealed record SaclReadResult
{
    private SaclReadResult(SaclReadStatus status, IReadOnlyList<SaclAuditRule> rules, string? detail)
    {
        Status = status;
        Rules = rules;
        Detail = detail;
    }

    /// <summary>Ausgang.</summary>
    public SaclReadStatus Status { get; }

    /// <summary>Gelesene Einträge; leer, wenn nicht <see cref="SaclReadStatus.Ok"/>.</summary>
    public IReadOnlyList<SaclAuditRule> Rules { get; }

    /// <summary>Kurzer Grund (deutsch, ohne Pfade und Identitäten).</summary>
    public string? Detail { get; }

    /// <summary>Gelesen.</summary>
    public static SaclReadResult Ok(IReadOnlyList<SaclAuditRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        return new SaclReadResult(SaclReadStatus.Ok, rules, null);
    }

    /// <summary>Ordner nicht erreichbar.</summary>
    public static SaclReadResult Unreachable(string? detail = null) =>
        new(SaclReadStatus.Unreachable, [], detail);

    /// <summary>SACL nicht lesbar.</summary>
    public static SaclReadResult Failed(string detail)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(detail);
        return new SaclReadResult(SaclReadStatus.Failed, [], detail);
    }
}

/// <summary>Liest die Überwachungseinträge (SACL) eines lokalen Ordners (unter Windows über <c>FileSecurity</c>).</summary>
public interface ISaclReader
{
    /// <summary>Liest die SACL von <paramref name="localPath"/>; der Aufrufer gibt nur aufgelöste Pfade der Konfiguration an.</summary>
    Task<SaclReadResult> ReadAsync(string localPath, CancellationToken ct);
}

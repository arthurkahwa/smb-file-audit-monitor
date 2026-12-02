namespace SmbFileAuditMonitor.Shared.Auditing;

/// <summary>Unterkategorien der Systemüberwachungsrichtlinie, die der Watcher prüft (Spec 3b.5).</summary>
public enum AuditSubcategory
{
    /// <summary>„File System“ – Voraussetzung für 4656/4663 (Dateizugriffe).</summary>
    FileSystem,

    /// <summary>„File Share“ – nur für Server mit <c>EnableFileShareAuditing</c> (5140/5145).</summary>
    FileShare,
}

/// <summary>
/// Sprachunabhängige GUIDs der Unterkategorien. <c>auditpol</c> lokalisiert Namen und Einstellungen, die GUID
/// bleibt gleich; deshalb wird nie über den Namen abgefragt.
/// </summary>
public static class AuditSubcategories
{
    private static readonly Guid FileSystemGuid = new("0CCE921D-69AE-11D9-BED3-505054503030");
    private static readonly Guid FileShareGuid = new("0CCE9224-69AE-11D9-BED3-505054503030");

    /// <summary>GUID der Unterkategorie.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Unbekannter Enum-Wert.</exception>
    public static Guid GuidOf(AuditSubcategory subcategory) => subcategory switch
    {
        AuditSubcategory.FileSystem => FileSystemGuid,
        AuditSubcategory.FileShare => FileShareGuid,
        _ => throw new ArgumentOutOfRangeException(nameof(subcategory), subcategory, "Unbekannte Unterkategorie."),
    };
}

/// <summary>
/// Feste Argumente für <c>auditpol</c>. Es gibt keinen Weg, freien Text einzuschleusen: die Argumente leiten sich
/// ausschließlich aus dem Enum ab.
/// </summary>
public static class AuditpolArguments
{
    /// <summary>Argumente für „Einstellung dieser Unterkategorie als CSV ausgeben“.</summary>
    public static IReadOnlyList<string> For(AuditSubcategory subcategory) =>
        ["/get", "/subcategory:" + AuditSubcategories.GuidOf(subcategory).ToString("B").ToUpperInvariant(), "/r"];
}

/// <summary>Eingestellte Überwachung einer Unterkategorie.</summary>
public sealed record AuditPolicySetting(bool Success, bool Failure);

/// <summary>
/// Ergebnis des Lesens einer Richtlinie. Entweder <see cref="Setting"/> oder <see cref="Error"/> ist gesetzt; jeder
/// Fehler gilt als „nicht aktiv“ (fail closed).
/// </summary>
public sealed record AuditPolicyReading
{
    private AuditPolicyReading(AuditPolicySetting? setting, string? error)
    {
        Setting = setting;
        Error = error;
    }

    /// <summary>Gelesene Einstellung; <c>null</c> bei Fehler.</summary>
    public AuditPolicySetting? Setting { get; }

    /// <summary>Fehlerbeschreibung (deutsch, ohne Rohausgabe); <c>null</c> bei Erfolg.</summary>
    public string? Error { get; }

    /// <summary>Nur wahr, wenn zweifelsfrei gelesen wurde, dass „Erfolg“ überwacht wird.</summary>
    public bool SuccessAudited => Setting is { Success: true };

    /// <summary>Erfolgreich gelesen.</summary>
    public static AuditPolicyReading Ok(AuditPolicySetting setting)
    {
        ArgumentNullException.ThrowIfNull(setting);
        return new AuditPolicyReading(setting, null);
    }

    /// <summary>Nicht lesbar oder nicht auswertbar.</summary>
    public static AuditPolicyReading Failed(string error)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(error);
        return new AuditPolicyReading(null, error);
    }
}

/// <summary>Liest die Systemüberwachungsrichtlinie (unter Windows über <c>auditpol</c>).</summary>
public interface IAuditPolicyReader
{
    /// <summary>Liest die Einstellung; wirft nicht (Ausnahmen außer Abbruch werden zum Fehlerergebnis).</summary>
    Task<AuditPolicyReading> ReadAsync(AuditSubcategory subcategory, CancellationToken ct);
}

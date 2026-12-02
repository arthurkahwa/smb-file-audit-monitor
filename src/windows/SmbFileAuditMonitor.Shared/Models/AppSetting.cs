namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Über die Einstellungsseite gesetzte Abweichung vom Standardwert (<c>dbo.AppSettings</c>, Issue #31).</summary>
public sealed class AppSetting
{
    /// <summary>Konfigurationsschlüssel, z. B. <c>CollectionEngine:CoalesceWindowMs</c>.</summary>
    public string SettingKey { get; set; } = string.Empty;

    /// <summary>Invariant normalisierter Wert.</summary>
    public string SettingValue { get; set; } = string.Empty;

    /// <summary>Administrator der letzten Änderung.</summary>
    public string ChangedBy { get; set; } = string.Empty;

    /// <summary>Zeitpunkt der letzten Änderung (UTC), vom Server gesetzt.</summary>
    public DateTime ChangedOn { get; set; }
}

namespace SmbFileAuditMonitor.WebApp.Settings;

/// <summary>Gespeicherter, vom Standard abweichender Wert einer Einstellung (<c>dbo.AppSettings</c>).</summary>
public sealed record StoredSetting(string Value, string ChangedBy, DateTime ChangedOn);

/// <summary>Tatsächlich vorgenommene Änderung; <c>null</c> heißt „kein gespeicherter Wert“ (Standard gilt).</summary>
public sealed record SettingChange(string Key, string? OldValue, string? NewValue);

/// <summary>Ablage der Einstellungen. Jede Änderung wird in derselben Transaktion im <c>AppAuditLog</c> vermerkt.</summary>
public interface ISettingsStore
{
    /// <summary>Alle gespeicherten Werte, Schlüssel exakt wie im Katalog.</summary>
    Task<IReadOnlyDictionary<string, StoredSetting>> GetAllAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Übernimmt die bereits validierten Werte (<c>null</c> = zurück auf Standard). Unveränderte Werte erzeugen weder
    /// Schreibzugriff noch Audit-Eintrag. Liefert die tatsächlich geänderten Schlüssel.
    /// </summary>
    Task<IReadOnlyList<SettingChange>> ApplyAsync(
        IReadOnlyDictionary<string, string?> values, string actor, string? sourceIp, CancellationToken cancellationToken);
}

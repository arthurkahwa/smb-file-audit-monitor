using System.Globalization;
using Microsoft.Extensions.Configuration;

namespace SmbFileAuditMonitor.Shared.Settings;

/// <summary>Datentyp einer Einstellung.</summary>
public enum SettingKind
{
    /// <summary>Ganzzahl.</summary>
    Number,

    /// <summary>Wahrheitswert (<c>true</c>/<c>false</c>).</summary>
    Toggle,

    /// <summary>Dezimalzahl im invarianten Format (Punkt als Trennzeichen).</summary>
    Fraction,
}

/// <summary>
/// Änderbare Einstellung mit Wertebereich. <see cref="Fallback"/> gilt, wenn weder die Konfiguration noch die Ablage
/// einen Wert liefert. Werte werden invariant normalisiert gespeichert.
/// </summary>
public sealed record SettingDefinition(string Key, string Group, string Label, SettingKind Kind, decimal Min, decimal Max, string Fallback)
{
    /// <summary>Prüft und normalisiert einen Eingabewert; die Fehlermeldung enthält den Wert bewusst nicht.</summary>
    public bool TryNormalize(string? raw, out string normalized, out string error)
    {
        normalized = string.Empty;
        error = string.Empty;
        var text = raw?.Trim() ?? string.Empty;
        switch (Kind)
        {
            case SettingKind.Toggle:
                if (bool.TryParse(text, out var flag) && !text.Contains(' ', StringComparison.Ordinal))
                {
                    normalized = flag ? "true" : "false";
                    return true;
                }

                error = "Erwartet wird true oder false.";
                return false;

            case SettingKind.Number:
                if (!long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var whole))
                {
                    error = "Erwartet wird eine Ganzzahl.";
                    return false;
                }

                return InRange(whole, out normalized, out error);

            case SettingKind.Fraction:
                if (!decimal.TryParse(text, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var fraction))
                {
                    error = "Erwartet wird eine Dezimalzahl mit Punkt.";
                    return false;
                }

                return InRange(fraction, out normalized, out error);

            default:
                error = "Unbekannter Typ.";
                return false;
        }
    }

    /// <summary>Wirksamer Standardwert: Konfiguration (appsettings, Umgebungsvariablen), sonst <see cref="Fallback"/>.</summary>
    public string DefaultFrom(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return TryNormalize(configuration[Key], out var value, out _) ? value : Fallback;
    }

    private bool InRange(decimal value, out string normalized, out string error)
    {
        normalized = string.Empty;
        error = string.Empty;
        if (value < Min || value > Max)
        {
            error = string.Create(CultureInfo.InvariantCulture, $"Erlaubt ist {Min:G29} bis {Max:G29}.");
            return false;
        }

        // G29 entfernt nachgestellte Nullen (0.80 → 0.8)
        normalized = value.ToString("G29", CultureInfo.InvariantCulture);
        return true;
    }
}

/// <summary>
/// Katalog der über die Einstellungsseite änderbaren Engine- und Anzeigeparameter (Issue #31). Diese Werte sind laut
/// Spec 0.3 in beiden Umgebungen identisch; die fünf umgebungsspezifischen Schlüssel und alle Geheimnisse stehen bewusst
/// nicht im Katalog und sind damit nie änderbar.
/// </summary>
public static class SettingsCatalog
{
    /// <summary>Maximale Schlüssellänge (Spalte <c>AppSettings.SettingKey</c>).</summary>
    public const int MaxKeyLength = 128;

    /// <summary>Maximale Wertlänge (Spalte <c>AppSettings.SettingValue</c>).</summary>
    public const int MaxValueLength = 400;

    /// <summary>Alle Einträge in Anzeigereihenfolge.</summary>
    public static IReadOnlyList<SettingDefinition> All { get; } =
    [
        // Correlation-Engine (Spec 3b.12)
        new("CollectionEngine:CoalesceWindowMs", "Engine", "Coalescing-Fenster (ms)", SettingKind.Number, 100, 10_000, "750"),
        new("CollectionEngine:CorrelationWindowMs", "Engine", "Korrelationsfenster (ms)", SettingKind.Number, 500, 30_000, "2000"),
        new("CollectionEngine:CorrelationGraceMs", "Engine", "Nachlaufzeit Korrelation (ms)", SettingKind.Number, 1_000, 120_000, "8000"),
        new("CollectionEngine:MaxClockSkewMs", "Engine", "Maximale Uhrenabweichung (ms)", SettingKind.Number, 0, 60_000, "2000"),
        new("CollectionEngine:SaclCheckIntervalMinutes", "Engine", "SACL-Prüfintervall (min)", SettingKind.Number, 5, 1_440, "60"),
        new("CollectionEngine:EnableBaselineScan", "Engine", "Basis-Scan beim Start", SettingKind.Toggle, 0, 0, "true"),
        new("CollectionEngine:EnableDowntimeReconciliation", "Engine", "Abgleich nach Ausfallzeit", SettingKind.Toggle, 0, 0, "true"),
        new("CollectionEngine:WatchPermissionChanges", "Engine", "Rechteänderungen erfassen", SettingKind.Toggle, 0, 0, "true"),

        // Bereinigung des Security-Logs (Spec Component 3)
        new("EventLogScrubSettings:EnableAutoScrub", "Engine", "Automatische Log-Bereinigung", SettingKind.Toggle, 0, 0, "true"),
        new("EventLogScrubSettings:ScrubIntervalMinutes", "Engine", "Bereinigungsintervall (min)", SettingKind.Number, 1, 1_440, "10"),
        // Untergrenze = Mindest-Sicherheitsabstand des Scrubbers (ScrubOptions.MinimumSafetyMargin), Standard dessen 24 h
        new("EventLogScrubSettings:RetainRecentMinutes", "Engine", "Jüngste Ereignisse behalten (min)", SettingKind.Number, 60, 1_440, "1440"),

        // Ledger-Prüfung (Spec 1b)
        new("LedgerSettings:VerificationIntervalHours", "Engine", "Ledger-Prüfintervall (h)", SettingKind.Number, 1, 168, "6"),
        new("LedgerSettings:DigestIntervalMinutes", "Engine", "Digest-Intervall (min)", SettingKind.Number, 5, 1_440, "30"),

        // ML (Spec Component 6)
        new("MlSettings:AnomalyScoreThreshold", "Engine", "Anomalie-Schwellwert", SettingKind.Fraction, 0, 1, "0.75"),

        // Anzeige / Live-Feed
        new("EventFeed:PollIntervalMs", "Anzeige", "Live-Feed-Abfrageintervall (ms)", SettingKind.Number, 250, 60_000, "1000"),
        new("EventFeed:BatchSize", "Anzeige", "Live-Feed-Stapelgröße", SettingKind.Number, 10, 1_000, "200"),
        new("EventFeed:ReplayMax", "Anzeige", "Maximale Nachlieferung nach Verbindungsabbruch", SettingKind.Number, 0, 5_000, "500"),
    ];

    private static readonly Dictionary<string, SettingDefinition> ByKey = All.ToDictionary(d => d.Key, StringComparer.Ordinal);

    /// <summary>Sucht einen Eintrag; Schlüssel werden exakt verglichen.</summary>
    public static bool TryGet(string key, out SettingDefinition definition) => ByKey.TryGetValue(key, out definition!);
}

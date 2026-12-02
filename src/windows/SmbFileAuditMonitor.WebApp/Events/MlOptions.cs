namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>Konfiguration Abschnitt <c>MlSettings</c> (Spec Component 6), soweit die WebApp sie verwendet.</summary>
public sealed class MlOptions
{
    /// <summary>Abschnittsname.</summary>
    public const string SectionName = "MlSettings";

    /// <summary>Anomalie-Schwellwert (0 bis 1, Standard 0,75): Bezugslinie der Anzeige.</summary>
    public double AnomalyScoreThreshold { get; set; } = 0.75;
}

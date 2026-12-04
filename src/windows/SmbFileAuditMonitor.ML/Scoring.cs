namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Eingabe der Bewertung: ein Ledger-Ereignis ohne Klaridentität (nur das Pseudonym <paramref name="SubjectId"/>).
/// </summary>
/// <param name="EventId">Id in <c>FileAuditEvents</c>.</param>
/// <param name="SubjectId">Pseudonym des Akteurs.</param>
/// <param name="ShareId">Überwachte Freigabe.</param>
/// <param name="Action">Create|Update|Delete|Rename|PermissionChange|Move.</param>
/// <param name="FilePath">Bereinigter Dateipfad.</param>
/// <param name="Timestamp">Ereigniszeit (UTC).</param>
public sealed record AuditActivity(long EventId, long SubjectId, int ShareId, string Action, string FilePath, DateTime Timestamp);

/// <summary>Ergebnis je Ereignis, Zeile für <c>FileAuditEventScores</c>.</summary>
/// <param name="EventId">Id in <c>FileAuditEvents</c>.</param>
/// <param name="AnomalyScore">0,0 (normal) bis 1,0 (hochgradig auffällig).</param>
/// <param name="RiskLevel">Low|Medium|High|Critical.</param>
/// <param name="IsSuspicious">Score ≥ Schwellwert; dann immer High oder Critical.</param>
/// <param name="ModelVersion">Basislinie (<see cref="ActivityScorer.BaselineVersion"/>) oder Modellversion.</param>
public sealed record ActivityScore(long EventId, double AnomalyScore, string RiskLevel, bool IsSuspicious, string ModelVersion);

/// <summary>Risikostufen (Schreibweise wie in <c>FileAuditEventScores.RiskLevel</c> und in der Oberfläche).</summary>
public static class RiskLevels
{
    public const string Low = "Low";
    public const string Medium = "Medium";
    public const string High = "High";
    public const string Critical = "Critical";

    /// <summary>Untergrenze für Medium.</summary>
    public const double MediumFrom = 0.5;

    /// <summary>Untergrenze für Critical (mindestens der Schwellwert).</summary>
    public const double CriticalFrom = 0.9;

    /// <summary>
    /// Bildet einen Score auf Stufe und Verdachtsflag ab. Invariante (Spec 4b): verdächtig ⇔ High oder Critical.
    /// </summary>
    public static (string Level, bool Suspicious) FromScore(double score, double threshold)
    {
        if (score >= threshold)
            return (score >= Math.Max(CriticalFrom, threshold) ? Critical : High, true);
        return (score >= MediumFrom ? Medium : Low, false);
    }
}

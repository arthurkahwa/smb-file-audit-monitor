namespace SmbFileAuditMonitor.WebApp.Ml;

// API-Vertrag der ML-Endpunkte für Web-Konsole und iPad (docs/ml-guide.md, Abschnitt „API“). JSON in camelCase,
// Zeiten in UTC (ISO 8601). Felder werden nur ergänzt, nie umbenannt oder entfernt.

/// <summary>
/// Antwort von <c>GET /api/ml/summary</c> – aggregierte Übersichten für das Dashboard. Zählungen beziehen sich auf den
/// heutigen Tag (UTC, nach Ereigniszeit); <c>ByAction</c>/<c>ByRisk</c> ebenfalls auf heute.
/// </summary>
public sealed record MlSummary(
    long TodayCount,
    long SuspiciousCount,
    long HighRiskCount,
    int ServersOnline,
    Dictionary<string, long> ByAction,
    Dictionary<string, long> ByRisk,
    IReadOnlyList<ServerSnapshot> ByServer);

/// <summary>Eine Zeile in <see cref="MlSummary.ByServer"/> (heute).</summary>
public sealed record ServerSnapshot(int Id, string Name, long EventCount, long SuspiciousCount);

/// <summary>Zeile für <c>GET /api/ml/trends</c> – Ereignisse je Stunde (Ereigniszeit) für Chart.js.</summary>
public sealed record TrendPoint(DateTimeOffset Hour, long Total, long Suspicious, long HighRisk);

/// <summary>Zeile für <c>GET /api/ml/top-risky</c> – Ereignisse mit dem höchsten Anomalie-Score.</summary>
public sealed record RiskyFile(string FilePath, long SubjectId, double Score, string? RiskLevel, string? SubjectName = null);

/// <summary>Zeile für <c>GET /api/ml/top-users</c> – Pseudonyme mit verdächtigen Ereignissen, nach mittlerem Score.</summary>
public sealed record TopUser(long SubjectId, long Count, double AvgScore, string? SubjectName = null);

/// <summary>Zeile für <c>GET /api/ml/anomaly-timeline</c> – Anomalie-Score je Stunde (nur bewertete Ereignisse).</summary>
public sealed record AnomalyPoint(DateTimeOffset Hour, double AvgScore, double MaxScore, long Scored);

/// <summary>
/// Antwort von <c>GET /api/ml/model-health</c>: Zustand von Modell und Bewertungsdienst (Issue #70).
/// <c>ScoringMode</c>: <c>Model</c>, <c>Baseline</c> (regelbasiert, Kaltstart) oder <c>Disabled</c>.
/// </summary>
public sealed record ModelHealth(
    bool Enabled,
    string ScoringMode,
    string ActiveModelVersion,
    DateTime? ModelTrainedOn,
    int? ModelTrainingEventCount,
    double? ModelTrainingAlertRate,
    DateTimeOffset? LastTrainingOn,
    string? LastTrainingOutcome,
    DateTimeOffset? NextRetrainOn,
    bool RetrainPending,
    DateTimeOffset? LastScoringRunOn,
    int LastScoredCount,
    long ScoredSinceStart,
    long? UnscoredBacklog,
    string? LastError,
    double AnomalyScoreThreshold,
    int MinTrainingEvents);

/// <summary>Antwort von <c>POST /api/ml/retrain</c> (202).</summary>
public sealed record RetrainResponse(bool Accepted, bool AlreadyPending);

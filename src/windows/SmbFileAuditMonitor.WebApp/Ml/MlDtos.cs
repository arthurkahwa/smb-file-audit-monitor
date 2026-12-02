namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>Antwort von <c>GET /api/ml/summary</c> – aggregierte Übersichten für das Dashboard.</summary>
public sealed record MlSummary(
    long TodayCount,
    long SuspiciousCount,
    long HighRiskCount,
    int ServersOnline,
    Dictionary<string, long> ByAction,
    Dictionary<string, long> ByRisk,
    IReadOnlyList<ServerSnapshot> ByServer);

/// <summary>Eine Zeile in <see cref="MlSummary.ByServer"/>.</summary>
public sealed record ServerSnapshot(int Id, string Name, long EventCount, long SuspiciousCount);

/// <summary>Zeile für <c>GET /api/ml/trends</c> – Zeitreihe für Chart.js.</summary>
public sealed record TrendPoint(DateTimeOffset Hour, long Total, long Suspicious, long HighRisk);

/// <summary>Zeile für <c>GET /api/ml/top-risky</c> – gefährdete Dateien.</summary>
public sealed record RiskyFile(string FilePath, long SubjectId, double Score, string? RiskLevel);

/// <summary>Zeile für <c>GET /api/ml/top-users</c> – nutzer mit höchster Score.</summary>
public sealed record TopUser(long SubjectId, long Count, double AvgScore);

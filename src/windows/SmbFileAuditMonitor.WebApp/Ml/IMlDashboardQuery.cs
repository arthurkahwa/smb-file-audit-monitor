namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>Schnittstelle für ML-Dashboard-Abfragen (Spec Component 2, Issue #33).</summary>
internal interface IMlDashboardQuery
{
    /// <summary>Liefert die aggregierten Dashboard-Zahlen für den heutigen Tag.</summary>
    Task<MlSummary> GetSummaryAsync(CancellationToken cancellationToken);

    /// <summary>Liefert die Zeitreihe für <paramref name="hours"/> Stunden.</summary>
    Task<IReadOnlyList<TrendPoint>> GetTrendsAsync(int hours, CancellationToken cancellationToken);

    /// <summary>Liefert dieTop-<paramref name="limit"/> gefährdeten Dateien.</summary>
    Task<IReadOnlyList<RiskyFile>> GetTopRiskyAsync(int limit, CancellationToken cancellationToken);

    /// <summary>Liefert dieTop-<paramref name="limit"> verdächtigen Benutzer.</summary>
    Task<IReadOnlyList<TopUser>> GetTopUsersAsync(int limit, CancellationToken cancellationToken);
}

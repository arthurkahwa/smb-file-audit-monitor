namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>Schnittstelle für ML-Dashboard-Abfragen (Spec Component 2, Issue #33/#70).</summary>
public interface IMlDashboardQuery
{
    /// <summary>Liefert die aggregierten Dashboard-Zahlen für den heutigen Tag.</summary>
    Task<MlSummary> GetSummaryAsync(CancellationToken cancellationToken);

    /// <summary>Liefert die Zeitreihe für <paramref name="hours"/> Stunden.</summary>
    Task<IReadOnlyList<TrendPoint>> GetTrendsAsync(int hours, CancellationToken cancellationToken);

    /// <summary>Liefert die Top-<paramref name="limit"/> Ereignisse nach Anomalie-Score.</summary>
    Task<IReadOnlyList<RiskyFile>> GetTopRiskyAsync(int limit, CancellationToken cancellationToken);

    /// <summary>Liefert die Top-<paramref name="limit"/> verdächtigen Pseudonyme.</summary>
    Task<IReadOnlyList<TopUser>> GetTopUsersAsync(int limit, CancellationToken cancellationToken);

    /// <summary>Liefert Mittel und Maximum des Anomalie-Scores je Stunde für <paramref name="hours"/> Stunden.</summary>
    Task<IReadOnlyList<AnomalyPoint>> GetAnomalyTimelineAsync(int hours, CancellationToken cancellationToken);
}

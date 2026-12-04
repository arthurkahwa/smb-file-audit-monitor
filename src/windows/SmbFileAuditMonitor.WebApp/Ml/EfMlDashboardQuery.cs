using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>
/// EF-Implementierung von <see cref="IMlDashboardQuery"/> über <see cref="FileAuditReadDbContext"/> (Issue #33/#70).
/// Zeitbezug ist die Ereigniszeit (<c>Timestamp</c>, UTC); Stundenbuckets über <c>DATEDIFF(hour, …)</c> ab einer
/// stundengenauen Basis, damit die Gruppierung vollständig in SQL läuft.
/// </summary>
public sealed class EfMlDashboardQuery(FileAuditReadDbContext db, TimeProvider time) : IMlDashboardQuery
{
    /// <inheritdoc />
    public async Task<MlSummary> GetSummaryAsync(CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var todayStart = now.Date;
        var today = db.FileAuditEvents.AsNoTracking().Where(e => e.Timestamp >= todayStart);

        var todayCount = await today.LongCountAsync(cancellationToken).ConfigureAwait(false);
        var suspiciousCount = await today.LongCountAsync(e => e.Score != null && e.Score.IsSuspicious == true, cancellationToken).ConfigureAwait(false);
        var highRiskCount = await today.LongCountAsync(e => e.Score != null && (e.Score.RiskLevel == "High" || e.Score.RiskLevel == "Critical"), cancellationToken)
            .ConfigureAwait(false);
        var serversOnline = await db.MonitoredServers.AsNoTracking().CountAsync(cancellationToken).ConfigureAwait(false);

        var byAction = (await today
            .GroupBy(e => e.Action)
            .Select(g => new { g.Key, Count = g.LongCount() })
            .ToListAsync(cancellationToken).ConfigureAwait(false))
            .OrderByDescending(a => a.Count)
            .ToDictionary(a => a.Key, a => a.Count);

        var byRisk = (await today
            .Where(e => e.Score != null)
            .GroupBy(e => e.Score!.RiskLevel ?? "Low")
            .Select(g => new { g.Key, Count = g.LongCount() })
            .ToListAsync(cancellationToken).ConfigureAwait(false))
            .OrderByDescending(r => r.Count)
            .ToDictionary(r => r.Key, r => r.Count);

        var byServer = await db.MonitoredServers.AsNoTracking()
            .Select(s => new ServerSnapshot(
                s.Id,
                s.DisplayName,
                today.LongCount(e => e.MonitoredServerId == s.Id),
                today.LongCount(e => e.MonitoredServerId == s.Id && e.Score != null && e.Score.IsSuspicious == true)))
            .ToListAsync(cancellationToken).ConfigureAwait(false);

        return new MlSummary(todayCount, suspiciousCount, highRiskCount, serversOnline, byAction, byRisk, byServer);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<TrendPoint>> GetTrendsAsync(int hours, CancellationToken cancellationToken)
    {
        var origin = HourOrigin(hours);
        var rows = await db.FileAuditEvents.AsNoTracking()
            .Where(e => e.Timestamp >= origin)
            .GroupBy(e => EF.Functions.DateDiffHour(origin, e.Timestamp))
            .Select(g => new
            {
                Bucket = g.Key,
                Total = g.LongCount(),
                Suspicious = g.LongCount(e => e.Score != null && e.Score.IsSuspicious == true),
                HighRisk = g.LongCount(e => e.Score != null && (e.Score.RiskLevel == "High" || e.Score.RiskLevel == "Critical")),
            })
            .ToListAsync(cancellationToken).ConfigureAwait(false);

        return [.. rows.OrderBy(r => r.Bucket).Select(r => new TrendPoint(Hour(origin, r.Bucket), r.Total, r.Suspicious, r.HighRisk))];
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<AnomalyPoint>> GetAnomalyTimelineAsync(int hours, CancellationToken cancellationToken)
    {
        var origin = HourOrigin(hours);
        var rows = await db.FileAuditEventScores.AsNoTracking()
            .Where(s => s.AnomalyScore != null && s.FileAuditEvent.Timestamp >= origin)
            .GroupBy(s => EF.Functions.DateDiffHour(origin, s.FileAuditEvent.Timestamp))
            .Select(g => new
            {
                Bucket = g.Key,
                Avg = g.Average(s => s.AnomalyScore!.Value),
                Max = g.Max(s => s.AnomalyScore!.Value),
                Count = g.LongCount(),
            })
            .ToListAsync(cancellationToken).ConfigureAwait(false);

        return [.. rows.OrderBy(r => r.Bucket).Select(r => new AnomalyPoint(Hour(origin, r.Bucket), Math.Round(r.Avg, 4), r.Max, r.Count))];
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<RiskyFile>> GetTopRiskyAsync(int limit, CancellationToken cancellationToken) =>
        await db.FileAuditEventScores.AsNoTracking()
            .Where(s => s.AnomalyScore != null && s.AnomalyScore > 0.0)
            .OrderByDescending(s => s.AnomalyScore)
            .ThenByDescending(s => s.FileAuditEventId)
            .Take(limit)
            .Select(s => new RiskyFile(s.FileAuditEvent.FilePath, s.FileAuditEvent.SubjectId, s.AnomalyScore!.Value, s.RiskLevel ?? "Low"))
            .ToListAsync(cancellationToken).ConfigureAwait(false);

    /// <inheritdoc />
    public async Task<IReadOnlyList<TopUser>> GetTopUsersAsync(int limit, CancellationToken cancellationToken) =>
        await db.FileAuditEventScores.AsNoTracking()
            .Where(s => s.IsSuspicious == true && s.AnomalyScore != null)
            .GroupBy(s => s.FileAuditEvent.SubjectId)
            .Select(g => new { SubjectId = g.Key, Count = g.LongCount(), AvgScore = g.Average(s => s.AnomalyScore!.Value) })
            .OrderByDescending(u => u.AvgScore)
            .ThenByDescending(u => u.Count)
            .Take(limit)
            .Select(u => new TopUser(u.SubjectId, u.Count, u.AvgScore))
            .ToListAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>Stundengenaue Basis: Beginn der Stunde, die <paramref name="hours"/> − 1 Stunden vor der aktuellen liegt.</summary>
    private DateTime HourOrigin(int hours)
    {
        var now = time.GetUtcNow().UtcDateTime;
        return new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc).AddHours(-(hours - 1));
    }

    private static DateTimeOffset Hour(DateTime origin, int bucket) => new(origin.AddHours(bucket), TimeSpan.Zero);
}

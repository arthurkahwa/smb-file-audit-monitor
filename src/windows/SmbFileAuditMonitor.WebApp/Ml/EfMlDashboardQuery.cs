using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Models;

namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>EF-Implementierung von <see cref="IMlDashboardQuery"/> über <see cref="FileAuditReadDbContext"/> (Issue #33).</summary>
internal sealed class EfMlDashboardQuery(FileAuditReadDbContext db) : IMlDashboardQuery
{
    /// <inheritdoc />
    public async Task<MlSummary> GetSummaryAsync(CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        var todayStart = new DateTime(now.Year, now.Month, now.Day, 0, 0, 0, DateTimeKind.Utc);
        var events = db.FileAuditEvents.AsNoTracking();
        var servers = db.MonitoredServers.AsNoTracking();

        var todayCount = (long)await events.CountAsync(e => e.IngestTime >= todayStart, cancellationToken).ConfigureAwait(false);
        var suspiciousCount = (long)await events.CountAsync(e => e.Score != null && e.Score.IsSuspicious == true, cancellationToken).ConfigureAwait(false);
        var highRiskCount = (long)await events.CountAsync(e => e.Score != null && (e.Score.RiskLevel == "High" || e.Score.RiskLevel == "Critical"), cancellationToken).ConfigureAwait(false);
        var serversOnline = await servers.CountAsync(cancellationToken).ConfigureAwait(false);

        var byAction = (await events
            .GroupBy(e => e.Action)
            .Select(g => new KeyValuePair<string, long>(g.Key, (long)g.Count()))
            .OrderByDescending(a => a.Value)
            .ToListAsync(cancellationToken).ConfigureAwait(false))
            .ToDictionary(a => a.Key, a => a.Value);

        var byRisk = (await events
            .Where(e => e.Score != null)
            .Select(e => (string)(e.Score!.RiskLevel ?? "Low"))
            .GroupBy(r => r)
            .Select(g => new KeyValuePair<string, long>(g.Key, (long)g.Count()))
            .OrderByDescending(r => r.Value)
            .ToListAsync(cancellationToken).ConfigureAwait(false))
            .ToDictionary(r => r.Key, r => r.Value);

        var byServer = (await servers
            .Select(s => new
            {
                s.Id,
                s.DisplayName,
                EventCount = events.Count(e => e.MonitoredServerId == s.Id),
                SuspiciousCount = events.Count(e => e.MonitoredServerId == s.Id && e.Score != null && e.Score!.IsSuspicious == true)
            })
            .Select(s => new ServerSnapshot(s.Id, s.DisplayName, s.EventCount, s.SuspiciousCount))
            .ToListAsync(cancellationToken).ConfigureAwait(false));

        return new MlSummary(todayCount, suspiciousCount, highRiskCount, serversOnline, byAction, byRisk, byServer);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<TrendPoint>> GetTrendsAsync(int hours, CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        var from = now.AddHours(-hours);
        var events = db.FileAuditEvents.AsNoTracking();

        return (await events
            .Where(e => e.IngestTime >= from)
            .Select(e => new
            {
                Hour = new DateTimeOffset(new DateTime(e.IngestTime.Year, e.IngestTime.Month, e.IngestTime.Day,
                    e.IngestTime.Hour, e.IngestTime.Minute, 0, DateTimeKind.Utc)),
                IsSuspicious = e.Score != null && e.Score.IsSuspicious == true,
                IsHighRisk = e.Score != null && (e.Score.RiskLevel == "High" || e.Score.RiskLevel == "Critical")
            })
            .GroupBy(a => a.Hour)
            .OrderBy(g => g.Key)
            .Select(g => new TrendPoint(
                g.Key,
                (long)g.Count(),
                (long)g.Count(a => a.IsSuspicious),
                (long)g.Count(a => a.IsHighRisk)))
            .ToListAsync(cancellationToken).ConfigureAwait(false));
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<RiskyFile>> GetTopRiskyAsync(int limit, CancellationToken cancellationToken)
    {
        var events = db.FileAuditEvents.AsNoTracking();

        return (await events
            .Where(e => e.Score != null)
            .Where(e => (e.Score!.AnomalyScore ?? 0.0) > 0.0)
            .Select(e => new { e.FilePath, e.SubjectId, Score = e.Score!.AnomalyScore!.Value, RiskLevel = e.Score.RiskLevel ?? "Low" })
            .OrderByDescending(a => a.Score)
            .Take(limit)
            .Select(a => new RiskyFile(a.FilePath, a.SubjectId, a.Score, a.RiskLevel))
            .ToListAsync(cancellationToken).ConfigureAwait(false));
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<TopUser>> GetTopUsersAsync(int limit, CancellationToken cancellationToken)
    {
        var events = db.FileAuditEvents.AsNoTracking();

        return (await events
            .Where(e => e.Score != null && e.Score.IsSuspicious == true)
            .GroupBy(e => e.SubjectId)
            .Select(g => new
            {
                g.Key,
                Count = (long)g.Count(),
                AvgScore = g.Average(e => e.Score!.AnomalyScore!.Value)
            })
            .OrderByDescending(u => u.AvgScore)
            .ThenByDescending(u => u.Count)
            .Take(limit)
            .Select(u => new TopUser(u.Key, u.Count, u.AvgScore))
            .ToListAsync(cancellationToken).ConfigureAwait(false));
    }
}

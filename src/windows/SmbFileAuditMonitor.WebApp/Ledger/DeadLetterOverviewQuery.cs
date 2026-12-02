using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>Lesender Zugriff auf die Dead-Letter-Übersicht.</summary>
public interface IDeadLetterOverviewQuery
{
    /// <summary>Zähler je Status und die jüngsten offenen Einträge.</summary>
    Task<DeadLetterOverview> GetAsync(CancellationToken ct);
}

/// <summary>EF-Implementierung; liest nie die Nutzlast (<c>RawPayloadJson</c>), nur Metadaten.</summary>
public sealed class EfDeadLetterOverviewQuery(FileAuditReadDbContext db) : IDeadLetterOverviewQuery
{
    private const int MaxItems = 50;
    private const int MaxReason = 300;

    /// <inheritdoc />
    public async Task<DeadLetterOverview> GetAsync(CancellationToken ct)
    {
        var counts = await db.DeadLetterEvents
            .GroupBy(d => d.Status)
            .Select(g => new { Status = g.Key, Count = g.Count() })
            .ToListAsync(ct).ConfigureAwait(false);
        int Count(string status) => counts.FirstOrDefault(c => c.Status == status)?.Count ?? 0;

        var rows = await db.DeadLetterEvents
            .Where(d => d.Status == "Pending")
            .OrderByDescending(d => d.CapturedOn).ThenByDescending(d => d.Id)
            .Take(MaxItems)
            .Select(d => new { d.Id, d.CapturedOn, d.MonitoredServerId, d.FailureReason, d.AttemptCount, d.Status })
            .ToListAsync(ct).ConfigureAwait(false);

        var items = rows.Select(r => new DeadLetterItem(
            r.Id,
            DateTime.SpecifyKind(r.CapturedOn, DateTimeKind.Utc),
            r.MonitoredServerId,
            r.FailureReason.Length > MaxReason ? r.FailureReason[..MaxReason] : r.FailureReason,
            r.AttemptCount,
            r.Status)).ToList();
        return new DeadLetterOverview(Count("Pending"), Count("Replayed"), Count("Discarded"), items);
    }
}

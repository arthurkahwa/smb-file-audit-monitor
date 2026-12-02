using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Ledger;

namespace SmbFileAuditMonitor.WebApp.Operations;

/// <summary>EF-Implementierung; liest nie die Dead-Letter-Nutzlast (<c>RawPayloadJson</c>), nur Metadaten.</summary>
public sealed class EfOperationsQuery(FileAuditReadDbContext db) : IOperationsQuery
{
    private const int MaxReason = 300;

    /// <inheritdoc />
    public async Task<DeadLetterPage> GetDeadLettersAsync(string? status, int page, int pageSize, CancellationToken ct)
    {
        var counts = await db.DeadLetterEvents.AsNoTracking()
            .GroupBy(d => d.Status)
            .Select(g => new { Status = g.Key, Count = g.Count() })
            .ToListAsync(ct).ConfigureAwait(false);
        int Count(string s) => counts.FirstOrDefault(c => c.Status == s)?.Count ?? 0;

        var query = db.DeadLetterEvents.AsNoTracking().Where(d => status == null || d.Status == status);
        var total = await query.CountAsync(ct).ConfigureAwait(false);
        var rows = await query
            .OrderByDescending(d => d.Id)
            .Skip((page - 1) * pageSize).Take(pageSize)
            .Select(d => new { d.Id, d.CapturedOn, d.MonitoredServerId, d.FailureReason, d.AttemptCount, d.Status })
            .ToListAsync(ct).ConfigureAwait(false);

        var items = rows.Select(r => new DeadLetterItem(
            r.Id, Utc(r.CapturedOn), r.MonitoredServerId,
            r.FailureReason.Length > MaxReason ? r.FailureReason[..MaxReason] : r.FailureReason,
            r.AttemptCount, r.Status)).ToList();
        return new DeadLetterPage(items, page, pageSize, total, Count("Pending"), Count("Replayed"), Count("Discarded"));
    }

    /// <inheritdoc />
    public async Task<ReconciliationOverview> GetReconciliationAsync(int? shareId, int page, int pageSize, CancellationToken ct)
    {
        var shares = await db.MonitoredShares.AsNoTracking()
            .Where(s => shareId == null || s.Id == shareId)
            .Join(db.MonitoredServers.AsNoTracking(), s => s.MonitoredServerId, v => v.Id,
                (s, v) => new { s.Id, s.DisplayName, ServerId = v.Id, ServerName = v.DisplayName })
            .OrderBy(s => s.ServerName).ThenBy(s => s.DisplayName)
            .ToListAsync(ct).ConfigureAwait(false);

        var scans = db.ReconciliationScanRecords.AsNoTracking().Where(r => shareId == null || r.MonitoredShareId == shareId);

        var stats = (await scans
                .GroupBy(r => r.MonitoredShareId)
                .Select(g => new
                {
                    ShareId = g.Key,
                    CoverageOn = g.Where(r => r.Status == "Completed").Max(r => r.CompletedOn),
                    LastScanOn = g.Max(r => r.StartedOn),
                    Discrepancies = g.Sum(r => r.DiscrepanciesFound),
                })
                .ToListAsync(ct).ConfigureAwait(false))
            .ToDictionary(x => x.ShareId);

        // Status des jüngsten Laufs je Freigabe (Ties über Id)
        var latest = (await scans
                .Where(r => !scans.Any(o => o.MonitoredShareId == r.MonitoredShareId
                                            && (o.StartedOn > r.StartedOn || (o.StartedOn == r.StartedOn && o.Id > r.Id))))
                .Select(r => new { r.MonitoredShareId, r.Status })
                .ToListAsync(ct).ConfigureAwait(false))
            .ToDictionary(x => x.MonitoredShareId, x => x.Status);

        var coverage = shares.Select(s =>
        {
            stats.TryGetValue(s.Id, out var st);
            return new ShareCoverageDto(
                s.Id, s.DisplayName, s.ServerId, s.ServerName, UtcOrNull(st?.CoverageOn), UtcOrNull(st?.LastScanOn),
                latest.GetValueOrDefault(s.Id), st?.Discrepancies ?? 0);
        }).ToList();

        var names = shares.ToDictionary(s => s.Id, s => s.DisplayName);
        var total = await scans.CountAsync(ct).ConfigureAwait(false);
        var rows = await scans
            .OrderByDescending(r => r.StartedOn).ThenByDescending(r => r.Id)
            .Skip((page - 1) * pageSize).Take(pageSize)
            .ToListAsync(ct).ConfigureAwait(false);

        var items = rows.Select(r => new ReconciliationScanDto(
            r.Id, r.MonitoredServerId, r.MonitoredShareId, names.GetValueOrDefault(r.MonitoredShareId, string.Empty),
            Utc(r.StartedOn), UtcOrNull(r.CompletedOn), r.ScanType, r.FilesScanned, r.DiscrepanciesFound, r.Status, r.Error)).ToList();

        return new ReconciliationOverview(coverage, items, page, pageSize, total);
    }

    private static DateTime Utc(DateTime value) => DateTime.SpecifyKind(value, DateTimeKind.Utc);

    private static DateTime? UtcOrNull(DateTime? value) => value is { } v ? Utc(v) : null;
}

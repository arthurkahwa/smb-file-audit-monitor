using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>Lesezugriff auf das Ereignisprotokoll (gefilterte Seiten, Auswahllisten).</summary>
public interface IEventLogQuery
{
    /// <summary>Liefert eine Seite absteigend nach Ledger-Id (Keyset über <see cref="EventFilter.BeforeId"/>).</summary>
    Task<EventPage> GetPageAsync(EventFilter filter, CancellationToken cancellationToken);

    /// <summary>Server und Freigaben für die Filterlisten.</summary>
    Task<EventLookups> GetLookupsAsync(CancellationToken cancellationToken);
}

/// <summary>Lesezugriff auf neue Ledger-Zeilen für Live-Feed und Gap-Replay.</summary>
public interface ILedgerTail
{
    /// <summary>
    /// Liefert bis zu <paramref name="limit"/> Zeilen mit Id größer <paramref name="afterId"/>, aufsteigend.
    /// Zeilen jünger als <paramref name="visibleUntilUtc"/> (nach <c>IngestTime</c>) und alles dahinter bleiben
    /// ausgespart, damit keine noch nicht festgeschriebene Zeile mit kleinerer Id übersprungen wird.
    /// </summary>
    Task<IReadOnlyList<EventDto>> ReadAfterAsync(long afterId, int limit, DateTime visibleUntilUtc, CancellationToken cancellationToken);

    /// <summary>Höchste Ledger-Id (0, wenn leer).</summary>
    Task<long> GetMaxIdAsync(CancellationToken cancellationToken);
}

/// <summary>
/// EF-Implementierung über <see cref="FileAuditReadDbContext"/> (ohne Tracking). Projiziert ausschließlich die Spalten des
/// <see cref="EventDto"/>; <c>DataSubjects</c> und <c>ClientIpAddress</c> werden nie gelesen. Alle Filter sind parametrisiert.
/// </summary>
public sealed class EfEventLogQuery(FileAuditReadDbContext db) : IEventLogQuery, ILedgerTail
{
    private const int MaxLookups = 2000;

    /// <inheritdoc />
    public async Task<EventPage> GetPageAsync(EventFilter filter, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(filter);
        var pageSize = Math.Clamp(filter.PageSize, 1, EventFilterParser.MaxPageSize);

        var q = db.FileAuditEvents.AsNoTracking().AsQueryable();
        if (filter.ServerId is { } serverId)
        {
            q = q.Where(e => e.MonitoredServerId == serverId);
        }

        if (filter.ShareId is { } shareId)
        {
            q = q.Where(e => e.MonitoredShareId == shareId);
        }

        if (filter.Action is { } action)
        {
            q = q.Where(e => e.Action == action);
        }

        if (filter.AttributionState is { } state)
        {
            q = q.Where(e => e.AttributionState == state);
        }

        if (filter.FromUtc is { } from)
        {
            q = q.Where(e => e.Timestamp >= from);
        }

        if (filter.ToUtc is { } to)
        {
            q = q.Where(e => e.Timestamp <= to);
        }

        if (filter.SubjectId is { } subjectId)
        {
            q = q.Where(e => e.SubjectId == subjectId);
        }

        if (filter.BeforeId is { } before)
        {
            q = q.Where(e => e.Id < before);
        }

        // Eine Zeile mehr lesen, um „gibt es eine nächste Seite“ ohne Zusatzabfrage zu wissen
        var rows = await Project(q.OrderByDescending(e => e.Id).Take(pageSize + 1))
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var more = rows.Count > pageSize;
        if (more)
        {
            rows.RemoveAt(rows.Count - 1);
        }

        var items = rows.Select(ToDto).ToList();
        return new EventPage(items, more ? items[^1].Id : null);
    }

    /// <inheritdoc />
    public async Task<EventLookups> GetLookupsAsync(CancellationToken cancellationToken)
    {
        var servers = await db.MonitoredServers.AsNoTracking().OrderBy(s => s.DisplayName).Take(MaxLookups)
            .Select(s => new LookupItem(s.Id, s.DisplayName)).ToListAsync(cancellationToken).ConfigureAwait(false);
        var shares = await db.MonitoredShares.AsNoTracking().OrderBy(s => s.DisplayName).Take(MaxLookups)
            .Select(s => new ShareLookupItem(s.Id, s.DisplayName, s.MonitoredServerId)).ToListAsync(cancellationToken).ConfigureAwait(false);
        return new EventLookups(servers, shares);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<EventDto>> ReadAfterAsync(long afterId, int limit, DateTime visibleUntilUtc, CancellationToken cancellationToken)
    {
        var take = Math.Clamp(limit, 1, EventFeedOptions.MaxReplayLimit + 1);
        var ledger = db.FileAuditEvents.AsNoTracking();

        // Die erste noch nicht „gesetzte“ Zeile begrenzt die Auslieferung: nichts dahinter wird vorgezogen
        var firstInvisible = await ledger.Where(e => e.Id > afterId && e.IngestTime > visibleUntilUtc)
            .MinAsync(e => (long?)e.Id, cancellationToken).ConfigureAwait(false);

        var q = ledger.Where(e => e.Id > afterId);
        if (firstInvisible is { } stop)
        {
            q = q.Where(e => e.Id < stop);
        }

        var rows = await Project(q.OrderBy(e => e.Id).Take(take)).ToListAsync(cancellationToken).ConfigureAwait(false);
        return rows.Select(ToDto).ToList();
    }

    /// <inheritdoc />
    public async Task<long> GetMaxIdAsync(CancellationToken cancellationToken) =>
        await db.FileAuditEvents.AsNoTracking().MaxAsync(e => (long?)e.Id, cancellationToken).ConfigureAwait(false) ?? 0;

    private static IQueryable<Row> Project(IQueryable<Shared.Models.FileAuditEvent> q) => q.Select(e => new Row
    {
        Id = e.Id,
        Timestamp = e.Timestamp,
        Action = e.Action,
        FilePath = e.FilePath,
        PathTruncated = e.PathTruncated,
        OldFilePath = e.OldFilePath,
        ServerId = e.MonitoredServerId,
        ServerName = e.MonitoredServer.DisplayName,
        ShareId = e.MonitoredShareId,
        ShareName = e.MonitoredShare.DisplayName,
        AttributionState = e.AttributionState,
        CorrelationConfidence = e.CorrelationConfidence,
        SubjectId = e.SubjectId,
        RiskLevel = e.Score != null ? e.Score.RiskLevel : null,
        AnomalyScore = e.Score != null ? e.Score.AnomalyScore : null,
        IsSuspicious = e.Score != null ? e.Score.IsSuspicious : null,
    });

    private static EventDto ToDto(Row r) => new(
        r.Id, new DateTimeOffset(DateTime.SpecifyKind(r.Timestamp, DateTimeKind.Utc)), r.Action, r.FilePath, r.PathTruncated, r.OldFilePath,
        r.ServerId, r.ServerName, r.ShareId, r.ShareName, r.AttributionState, r.CorrelationConfidence, r.SubjectId,
        r.RiskLevel, r.AnomalyScore, r.IsSuspicious);

    /// <summary>Projektionszeile (DateTime aus SQL, wird erst im Speicher zu UTC-Offset).</summary>
    private sealed class Row
    {
        public long Id { get; init; }

        public DateTime Timestamp { get; init; }

        public string Action { get; init; } = string.Empty;

        public string FilePath { get; init; } = string.Empty;

        public bool PathTruncated { get; init; }

        public string? OldFilePath { get; init; }

        public int ServerId { get; init; }

        public string ServerName { get; init; } = string.Empty;

        public int ShareId { get; init; }

        public string ShareName { get; init; } = string.Empty;

        public string AttributionState { get; init; } = string.Empty;

        public double CorrelationConfidence { get; init; }

        public long SubjectId { get; init; }

        public string? RiskLevel { get; init; }

        public double? AnomalyScore { get; init; }

        public bool? IsSuspicious { get; init; }
    }
}

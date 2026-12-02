using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.WebApp.Servers;

/// <summary>
/// EF-Implementierung (ohne Tracking). Liest nur Spalten, die in die DTOs gehören: <c>IpAddress</c>, <c>DbPrincipal</c> und
/// <c>AuditConfigCheckRecords.Detail</c> werden nie geladen. Der Zustand wird hier aus den Rohdaten abgeleitet.
/// </summary>
public sealed class EfServerOverviewQuery(FileAuditReadDbContext db, IOptions<ServerOptions> options, TimeProvider time) : IServerOverviewQuery
{
    private const int MaxRows = 2000;

    /// <inheritdoc />
    public async Task<IReadOnlyList<ServerDto>> GetServersAsync(CancellationToken cancellationToken)
    {
        var rows = await db.MonitoredServers.AsNoTracking().OrderBy(s => s.DisplayName).Take(MaxRows)
            .Select(s => new ServerRow(s.Id, s.DisplayName, s.MachineName, s.IsEnabled, s.LastHeartbeatOn, s.WatcherVersion, s.LastScrubOn, s.EnableFileShareAuditing))
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        return await BuildServersAsync(rows, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<ServerDto?> GetServerAsync(int id, CancellationToken cancellationToken)
    {
        var rows = await db.MonitoredServers.AsNoTracking().Where(s => s.Id == id)
            .Select(s => new ServerRow(s.Id, s.DisplayName, s.MachineName, s.IsEnabled, s.LastHeartbeatOn, s.WatcherVersion, s.LastScrubOn, s.EnableFileShareAuditing))
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var built = await BuildServersAsync(rows, cancellationToken).ConfigureAwait(false);
        return built.Count > 0 ? built[0] : null;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ShareDto>> GetSharesAsync(int? serverId, CancellationToken cancellationToken)
    {
        var q = db.MonitoredShares.AsNoTracking().AsQueryable();
        if (serverId is { } sid)
        {
            q = q.Where(s => s.MonitoredServerId == sid);
        }

        return await LoadSharesAsync(q.OrderBy(s => s.MonitoredServer.DisplayName).ThenBy(s => s.DisplayName).Take(MaxRows), cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<ShareDto?> GetShareAsync(int id, CancellationToken cancellationToken)
    {
        var shares = await LoadSharesAsync(db.MonitoredShares.AsNoTracking().Where(s => s.Id == id), cancellationToken).ConfigureAwait(false);
        return shares.Count > 0 ? shares[0] : null;
    }

    private async Task<IReadOnlyList<ServerDto>> BuildServersAsync(List<ServerRow> servers, CancellationToken ct)
    {
        if (servers.Count == 0)
        {
            return [];
        }

        var ids = servers.Select(s => s.Id).ToList();
        var shares = await LoadSharesAsync(db.MonitoredShares.AsNoTracking().Where(s => ids.Contains(s.MonitoredServerId)), ct).ConfigureAwait(false);
        var now = time.GetUtcNow().UtcDateTime;
        var interval = TimeSpan.FromSeconds(Math.Max(1, options.Value.HeartbeatIntervalSeconds));
        return servers.Select(s => new ServerDto(
            s.Id, s.DisplayName, s.MachineName, ServerHealth.ServerStatus(s.IsEnabled, s.LastHeartbeatOn, now, interval),
            Utc(s.LastHeartbeatOn), s.WatcherVersion, Utc(s.LastScrubOn),
            shares.Count(x => x.ServerId == s.Id),
            shares.Count(x => x.ServerId == s.Id && x.IsEnabled && x.Audit.Severity != ServerHealth.SeverityNone),
            s.EnableFileShareAuditing)).ToList();
    }

    private async Task<IReadOnlyList<ShareDto>> LoadSharesAsync(IQueryable<Shared.Models.MonitoredShare> query, CancellationToken ct)
    {
        var shares = await query.Select(s => new ShareRow(
            s.Id, s.MonitoredServerId, s.MonitoredServer.DisplayName, s.UncPath, s.DisplayName, s.IsEnabled, s.Unresolved,
            s.IncludeSubdirectories, s.EnableReadAuditing, s.LastEventOn)).ToListAsync(ct).ConfigureAwait(false);
        if (shares.Count == 0)
        {
            return [];
        }

        var ids = shares.Select(s => s.Id).ToList();

        // Jüngste Prüfung je Freigabe: Aufsteigend lesen, die letzte Zeile je Freigabe gewinnt (Ties über Id)
        var checks = (await db.AuditConfigCheckRecords.AsNoTracking().Where(c => ids.Contains(c.MonitoredShareId))
                .Select(c => new { c.Id, c.MonitoredShareId, c.CheckedOn, c.AuditPolicyOk, c.SaclPresent, c.Reachable, c.FileShareAuditPolicyOk })
                .ToListAsync(ct).ConfigureAwait(false))
            .GroupBy(c => c.MonitoredShareId)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(c => c.CheckedOn).ThenByDescending(c => c.Id).First());

        var coverage = (await db.ReconciliationScanRecords.AsNoTracking()
                .Where(r => ids.Contains(r.MonitoredShareId) && r.Status == "Completed" && r.CompletedOn != null)
                .GroupBy(r => r.MonitoredShareId).Select(g => new { ShareId = g.Key, On = g.Max(r => r.CompletedOn) })
                .ToListAsync(ct).ConfigureAwait(false))
            .ToDictionary(x => x.ShareId, x => x.On);

        return shares.Select(s =>
        {
            checks.TryGetValue(s.Id, out var c);
            var check = c is null ? null : new ShareCheck(c.AuditPolicyOk, c.SaclPresent, c.Reachable, c.FileShareAuditPolicyOk);
            var (state, severity) = ServerHealth.AuditState(s.IsEnabled, s.Unresolved, check);
            return new ShareDto(
                s.Id, s.ServerId, s.ServerName, s.UncPath, s.DisplayName, s.IsEnabled, s.Unresolved, s.IncludeSubdirectories,
                s.EnableReadAuditing, Utc(s.LastEventOn), Utc(coverage.GetValueOrDefault(s.Id)),
                new AuditStatusDto(state, severity, Utc(c?.CheckedOn)));
        }).ToList();
    }

    private static DateTimeOffset? Utc(DateTime? value) =>
        value is { } v ? new DateTimeOffset(DateTime.SpecifyKind(v, DateTimeKind.Utc)) : null;

    private sealed record ServerRow(
        int Id, string DisplayName, string MachineName, bool IsEnabled, DateTime? LastHeartbeatOn, string? WatcherVersion,
        DateTime? LastScrubOn, bool EnableFileShareAuditing);

    private sealed record ShareRow(
        int Id, int ServerId, string ServerName, string UncPath, string DisplayName, bool IsEnabled, bool Unresolved,
        bool IncludeSubdirectories, bool EnableReadAuditing, DateTime? LastEventOn);
}

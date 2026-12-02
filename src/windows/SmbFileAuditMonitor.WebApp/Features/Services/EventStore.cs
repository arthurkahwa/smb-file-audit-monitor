using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Event-Datenbankzugriff mit Auflösung von Benutzername und Freigabe.</summary>
public sealed class EventStore(AuditDbContext context) : IEventStore
{
    public async Task<PaginatedList<FileAuditEventDto>> QueryAsync(AuditFilterDto filter)
    {
        IQueryable<FileAuditEvent> query = context.FileAuditEvents
            .Include(e => e.Score)
            .Include(e => e.DataSubject)
            .Include(e => e.MonitoredShare)
            .Include(e => e.MonitoredServer)
            .AsQueryable();

        if (!string.IsNullOrWhiteSpace(filter.UserName))
        {
            query = query.Where(e => e.DataSubject!.UserName!
                .Equals(filter.UserName, StringComparison.OrdinalIgnoreCase));
        }
        if (!string.IsNullOrWhiteSpace(filter.Action))
        {
            query = query.Where(e => e.Action.Equals(filter.Action, StringComparison.OrdinalIgnoreCase));
        }
        if (!string.IsNullOrWhiteSpace(filter.FilePathContains))
        {
            query = query.Where(e => e.FilePath.Contains(filter.FilePathContains));
        }
        if (filter.ShareId.HasValue)
        {
            query = query.Where(e => e.MonitoredShareId == filter.ShareId.Value);
        }
        if (filter.ServerId.HasValue)
        {
            query = query.Where(e => e.MonitoredServerId == filter.ServerId.Value);
        }
        if (filter.From.HasValue)
        {
            query = query.Where(e => e.Timestamp >= filter.From.Value);
        }
        if (filter.To.HasValue)
        {
            query = query.Where(e => e.Timestamp <= filter.To.Value);
        }
        if (!string.IsNullOrWhiteSpace(filter.RiskLevel))
        {
            query = query.Where(e => e.Score!.RiskLevel == filter.RiskLevel);
        }
        if (filter.SuspiciousOnly == true)
        {
            query = query.Where(e => e.Score!.IsSuspicious == true);
        }

        var total = await query.CountAsync().ConfigureAwait(false);
        var items = await query
            .OrderByDescending(e => e.Timestamp)
            .Skip((filter.Page - 1) * filter.PageSize)
            .Take(filter.PageSize)
            .Select(e => new FileAuditEventDto
            {
                Id = e.Id,
                FilePath = e.FilePath,
                Action = e.Action,
                UserName = e.DataSubject?.UserName ?? (e.AttributionState == "NoSubject" ? "[erased]" : "UNKNOWN"),
                Timestamp = e.Timestamp,
                OldFilePath = e.OldFilePath,
                ShareName = e.MonitoredShare?.DisplayName ?? string.Empty,
                ServerId = e.MonitoredServerId,
                ServerName = e.MonitoredServer?.DisplayName ?? string.Empty,
                AnomalyScore = e.Score?.AnomalyScore,
                RiskLevel = e.Score?.RiskLevel,
                IsSuspicious = e.Score?.IsSuspicious,
                ClientIpAddress = e.ClientIpAddress
            })
            .ToListAsync().ConfigureAwait(false);

        return new PaginatedList<FileAuditEventDto>(items, total, filter.Page, filter.PageSize);
    }

    public async Task<FileAuditEventDto?> GetByIdAsync(long id)
    {
        var evt = await context.FileAuditEvents
            .Include(e => e.Score)
            .Include(e => e.DataSubject)
            .Include(e => e.MonitoredShare)
            .Include(e => e.MonitoredServer)
            .FirstOrDefaultAsync(e => e.Id == id).ConfigureAwait(false);

        return evt is null ? null : new FileAuditEventDto
        {
            Id = evt.Id,
            FilePath = evt.FilePath,
            Action = evt.Action,
            UserName = evt.DataSubject?.UserName ?? (evt.AttributionState == "NoSubject" ? "[erased]" : "UNKNOWN"),
            Timestamp = evt.Timestamp,
            OldFilePath = evt.OldFilePath,
            ShareName = evt.MonitoredShare?.DisplayName ?? string.Empty,
            ServerId = evt.MonitoredServerId,
            ServerName = evt.MonitoredServer?.DisplayName ?? string.Empty,
            AnomalyScore = evt.Score?.AnomalyScore,
            RiskLevel = evt.Score?.RiskLevel,
            IsSuspicious = evt.Score?.IsSuspicious,
            ClientIpAddress = evt.ClientIpAddress
        };
    }

    public async Task<long> CountEventsTodayAsync(int? serverId)
    {
        var today = DateTime.UtcNow.Date;
        var query = context.FileAuditEvents.Where(e => e.Timestamp >= today);
        if (serverId.HasValue)
            query = query.Where(e => e.MonitoredServerId == serverId.Value);
        return await query.CountAsync().ConfigureAwait(false);
    }

    public async Task<long> CountEventsThisWeekAsync(int? serverId)
    {
        var weekAgo = DateTime.UtcNow.Date.AddDays(-7);
        var query = context.FileAuditEvents.Where(e => e.Timestamp >= weekAgo);
        if (serverId.HasValue)
            query = query.Where(e => e.MonitoredServerId == serverId.Value);
        return await query.CountAsync().ConfigureAwait(false);
    }
}

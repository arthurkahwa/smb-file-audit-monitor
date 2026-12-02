using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Server-Datenbankzugriff.</summary>
public sealed class ServerStore(AuditDbContext context) : IServerStore
{
    public async Task<IReadOnlyList<MonitoredServerDto>> GetAllAsync()
    {
        var servers = await context.MonitoredServers
            .Include(s => s.MonitoredShares)
            .Include(s => s.FileAuditEvents)
            .ToListAsync().ConfigureAwait(false);

        var now = DateTime.UtcNow;
        return servers.Select(s =>
        {
            var hoursSinceHeartbeat = s.LastHeartbeatOn is null
                ? double.MaxValue
                : (now - s.LastHeartbeatOn.Value).TotalHours;
            var health = s.IsEnabled
                ? (hoursSinceHeartbeat < 2 * 30 ? "Online" : "Offline")
                : "Disabled";

            return new MonitoredServerDto
            {
                Id = s.Id,
                MachineName = s.MachineName,
                DisplayName = s.DisplayName,
                IsEnabled = s.IsEnabled,
                HealthStatus = health,
                RegisteredOn = s.RegisteredOn,
                LastHeartbeatOn = s.LastHeartbeatOn,
                WatcherVersion = s.WatcherVersion,
                IpAddress = s.IpAddress,
                LastScrubOn = s.LastScrubOn,
                ShareCount = s.MonitoredShares.Count,
                EnabledShareCount = s.MonitoredShares.Count(x => x.IsEnabled),
                EventsToday = s.FileAuditEvents.Count(e => e.Timestamp >= now.Date),
                EnableFileShareAuditing = s.EnableFileShareAuditing
            };
        }).ToList().AsReadOnly();
    }

    public async Task<MonitoredServerDto?> GetByIdAsync(int id)
    {
        var server = await context.MonitoredServers
            .Include(s => s.MonitoredShares)
            .Include(s => s.FileAuditEvents)
            .FirstOrDefaultAsync(s => s.Id == id).ConfigureAwait(false);

        if (server is null) return null;

        var now = DateTime.UtcNow;
        var hoursSinceHeartbeat = server.LastHeartbeatOn is null
            ? double.MaxValue
            : (now - server.LastHeartbeatOn.Value).TotalHours;
        var health = server.IsEnabled
            ? (hoursSinceHeartbeat < 2 * 30 ? "Online" : "Offline")
            : "Disabled";

        return new MonitoredServerDto
        {
            Id = server.Id,
            MachineName = server.MachineName,
            DisplayName = server.DisplayName,
            IsEnabled = server.IsEnabled,
            HealthStatus = health,
            RegisteredOn = server.RegisteredOn,
            LastHeartbeatOn = server.LastHeartbeatOn,
            WatcherVersion = server.WatcherVersion,
            IpAddress = server.IpAddress,
            LastScrubOn = server.LastScrubOn,
            ShareCount = server.MonitoredShares.Count,
            EnabledShareCount = server.MonitoredShares.Count(x => x.IsEnabled),
            EventsToday = server.FileAuditEvents.Count(e => e.Timestamp >= now.Date),
            EnableFileShareAuditing = server.EnableFileShareAuditing
        };
    }

    public async Task UpsertHeartbeatAsync(ServerHeartbeatDto dto)
    {
        var server = await context.MonitoredServers
            .FirstOrDefaultAsync(s => s.InstanceId == dto.InstanceId).ConfigureAwait(false);

        if (server is null)
        {
            server = new MonitoredServer
            {
                InstanceId = dto.InstanceId,
                MachineName = dto.MachineName,
                DisplayName = dto.MachineName,
                WatcherVersion = dto.WatcherVersion,
                IpAddress = dto.IpAddress,
                RegisteredOn = DateTime.UtcNow,
                EnableFileShareAuditing = false
            };
            context.MonitoredServers.Add(server);
        }
        else
        {
            server.LastHeartbeatOn = DateTime.UtcNow;
            server.WatcherVersion = dto.WatcherVersion;
            server.IpAddress = dto.IpAddress;
            server.LastScrubOn = dto.LastScrubOn;
        }

        await context.SaveChangesAsync().ConfigureAwait(false);
    }

    public async Task UpdateAsync(int id, UpdateServerDto dto)
    {
        var server = await context.MonitoredServers.FindAsync(id).ConfigureAwait(false);
        if (server is null) return;

        if (dto.DisplayName is not null) server.DisplayName = dto.DisplayName;
        if (dto.IsEnabled.HasValue) server.IsEnabled = dto.IsEnabled.Value;

        await context.SaveChangesAsync().ConfigureAwait(false);
    }
}

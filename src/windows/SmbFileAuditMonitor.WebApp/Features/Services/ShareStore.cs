using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Freigaben-Datenbankzugriff.</summary>
public sealed class ShareStore(AuditDbContext context) : IShareStore
{
    public async Task<IReadOnlyList<MonitoredShareDto>> GetAllAsync()
    {
        var shares = await context.MonitoredShares
            .Include(s => s.MonitoredServer)
            .Include(s => s.FileAuditEvents)
            .ToListAsync().ConfigureAwait(false);

        return shares.Select(s => new MonitoredShareDto
        {
            Id = s.Id,
            ServerId = s.MonitoredServerId,
            ServerName = s.MonitoredServer.DisplayName,
            UncPath = s.UncPath,
            DisplayName = s.DisplayName,
            IsEnabled = s.IsEnabled,
            IncludeSubdirectories = s.IncludeSubdirectories,
            FileFilter = s.FileFilter,
            CreatedOn = s.CreatedOn,
            LastEventOn = s.LastEventOn,
            TotalEvents = (long)s.FileAuditEvents.Count(),
            ExcludePatterns = s.ExcludePatterns
        }).ToList().AsReadOnly();
    }

    public async Task<IReadOnlyList<MonitoredShareDto>> GetByServerIdAsync(int serverId)
    {
        var shares = await context.MonitoredShares
            .Where(s => s.MonitoredServerId == serverId)
            .Include(s => s.MonitoredServer)
            .ToListAsync().ConfigureAwait(false);

        return shares.Select(s => new MonitoredShareDto
        {
            Id = s.Id,
            ServerId = s.MonitoredServerId,
            ServerName = s.MonitoredServer.DisplayName,
            UncPath = s.UncPath,
            DisplayName = s.DisplayName,
            IsEnabled = s.IsEnabled,
            IncludeSubdirectories = s.IncludeSubdirectories,
            FileFilter = s.FileFilter,
            CreatedOn = s.CreatedOn,
            LastEventOn = s.LastEventOn,
            TotalEvents = (long)s.FileAuditEvents.Count(),
            ExcludePatterns = s.ExcludePatterns
        }).ToList().AsReadOnly();
    }

    public async Task<MonitoredShareDto?> GetByIdAsync(int id)
    {
        var share = await context.MonitoredShares
            .Include(s => s.MonitoredServer)
            .Include(s => s.FileAuditEvents)
            .FirstOrDefaultAsync(s => s.Id == id).ConfigureAwait(false);

        return share is null ? null : new MonitoredShareDto
        {
            Id = share.Id,
            ServerId = share.MonitoredServerId,
            ServerName = share.MonitoredServer.DisplayName,
            UncPath = share.UncPath,
            DisplayName = share.DisplayName,
            IsEnabled = share.IsEnabled,
            IncludeSubdirectories = share.IncludeSubdirectories,
            FileFilter = share.FileFilter,
            CreatedOn = share.CreatedOn,
            LastEventOn = share.LastEventOn,
            TotalEvents = (long)share.FileAuditEvents.Count(),
            ExcludePatterns = share.ExcludePatterns
        };
    }

    public async Task<MonitoredShareDto> CreateAsync(CreateShareDto dto)
    {
        var share = new MonitoredShare
        {
            MonitoredServerId = dto.ServerId,
            UncPath = dto.UncPath,
            DisplayName = dto.DisplayName,
            IsEnabled = true,
            IncludeSubdirectories = dto.IncludeSubdirectories,
            FileFilter = dto.FileFilter,
            CreatedOn = DateTime.UtcNow,
            ExcludePatterns = dto.ExcludePatterns
        };

        context.MonitoredShares.Add(share);
        await context.SaveChangesAsync().ConfigureAwait(false);

        return new MonitoredShareDto
        {
            Id = share.Id,
            ServerId = share.MonitoredServerId,
            ServerName = share.MonitoredServer?.DisplayName ?? string.Empty,
            UncPath = share.UncPath,
            DisplayName = share.DisplayName,
            IsEnabled = share.IsEnabled,
            IncludeSubdirectories = share.IncludeSubdirectories,
            FileFilter = share.FileFilter,
            CreatedOn = share.CreatedOn,
            TotalEvents = 0,
            ExcludePatterns = share.ExcludePatterns
        };
    }

    public async Task UpdateAsync(int id, UpdateShareDto dto)
    {
        var share = await context.MonitoredShares.FindAsync(id).ConfigureAwait(false);
        if (share is null) return;

        if (dto.DisplayName is not null) share.DisplayName = dto.DisplayName;
        if (dto.IsEnabled.HasValue) share.IsEnabled = dto.IsEnabled.Value;
        if (dto.IncludeSubdirectories.HasValue) share.IncludeSubdirectories = dto.IncludeSubdirectories.Value;
        if (dto.FileFilter is not null) share.FileFilter = dto.FileFilter;
        share.ExcludePatterns = dto.ExcludePatterns;

        await context.SaveChangesAsync().ConfigureAwait(false);
    }

    public async Task DeleteAsync(int id)
    {
        var share = await context.MonitoredShares.FindAsync(id).ConfigureAwait(false);
        if (share is null) return;

        share.IsEnabled = false; // Soft delete
        await context.SaveChangesAsync().ConfigureAwait(false);
    }
}

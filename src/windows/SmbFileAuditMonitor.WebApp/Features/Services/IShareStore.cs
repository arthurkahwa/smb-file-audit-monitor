using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Schnittstelle für Freigaben-Datenzugriff.</summary>
public interface IShareStore
{
    Task<IReadOnlyList<MonitoredShareDto>> GetAllAsync();
    Task<IReadOnlyList<MonitoredShareDto>> GetByServerIdAsync(int serverId);
    Task<MonitoredShareDto?> GetByIdAsync(int id);
    Task<MonitoredShareDto> CreateAsync(CreateShareDto dto);
    Task UpdateAsync(int id, UpdateShareDto dto);
    Task DeleteAsync(int id);
}

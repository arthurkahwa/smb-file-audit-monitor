using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Schnittstelle für Server-Datenzugriff.</summary>
public interface IServerStore
{
    Task<IReadOnlyList<MonitoredServerDto>> GetAllAsync();
    Task<MonitoredServerDto?> GetByIdAsync(int id);
    Task UpsertHeartbeatAsync(ServerHeartbeatDto dto);
    Task UpdateAsync(int id, UpdateServerDto dto);
}

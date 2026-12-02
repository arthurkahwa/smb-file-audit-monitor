using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Schnittstelle für Dead-Letter-Verwaltung.</summary>
public interface IDeadLetterStore
{
    Task<IReadOnlyList<DeadLetterEvent>> GetPendingAsync();
    Task<DeadLetterEvent?> GetByIdAsync(long id);
    Task<DeadLetterEvent> ReplayAsync(long id, string? newPayload = null);
    Task DiscardAsync(long id);
}

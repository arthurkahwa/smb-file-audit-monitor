using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Schnittstelle für Ledger-Verifikation.</summary>
public interface ILedgerVerificationService
{
    Task<LedgerVerificationDto> VerifyAsync(string triggerType = "OnDemand");
    Task<IReadOnlyList<LedgerVerificationDto>> GetRecentAsync(int limit = 20);
}

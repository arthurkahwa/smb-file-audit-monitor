using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Schnittstelle für ML-Zusammenfassungsabfragen.</summary>
public interface IMlSummaryService
{
    Task<MlSummaryDto> GetSummaryAsync();
    Task<MlInsightDto> GetInsightAsync();
}

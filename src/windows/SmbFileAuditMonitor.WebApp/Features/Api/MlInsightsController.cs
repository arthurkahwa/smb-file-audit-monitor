using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Features.Api;

/// <summary>REST-API für ML-Erkenntnisse und Zusammenfassungen.</summary>
[Route("api/[controller]")]
[ApiController]
public class MlInsightsController(IMlSummaryService mlSummaryService) : ControllerBase
{
    /// <summary>Vollständige ML-Zusammenfassung abrufen.</summary>
    [HttpGet("summary")]
    public async Task<MlSummaryDto> GetSummary()
    {
        return await mlSummaryService.GetSummaryAsync().ConfigureAwait(false);
    }

    /// <summary>Einfache ML-Erkenntnisse (_heute).</summary>
    [HttpGet("insight")]
    public async Task<MlInsightDto> GetInsight()
    {
        return await mlSummaryService.GetInsightAsync().ConfigureAwait(false);
    }
}

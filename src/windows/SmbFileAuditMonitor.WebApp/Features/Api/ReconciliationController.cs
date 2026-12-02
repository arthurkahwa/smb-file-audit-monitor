using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Features.Api;

/// <summary>REST-API für Rekonstruktions-Scans.</summary>
[Route("api/[controller]")]
[ApiController]
public class ReconciliationController(IReconciliationStore reconciliationStore) : ControllerBase
{
    /// <summary>Neuen Scan starten.</summary>
    [HttpPost]
    public async Task<IActionResult> StartScan([FromQuery] int serverId, [FromQuery] int shareId,
        [FromQuery] string scanType = "Manual")
    {
        var scan = await reconciliationStore.StartScanAsync(serverId, shareId, scanType).ConfigureAwait(false);
        return Ok(new { scan.Id, scan.ScanType, scan.Status });
    }

    /// <summary>Scan für eine Freigabe ausführen (vollständige Enumeration).</summary>
    [HttpPost("scan-share")]
    public async Task<IActionResult> ScanShare([FromQuery] int serverId, [FromQuery] int shareId)
    {
        await reconciliationStore.ScanShareAsync(serverId, shareId).ConfigureAwait(false);
        return Ok();
    }

    /// <summary>Letzte Scans abrufen.</summary>
    [HttpGet]
    public async Task<IReadOnlyList<ReconciliationScanDto>> GetRecent([FromQuery] int limit = 50)
    {
        return await reconciliationStore.GetRecentAsync(limit).ConfigureAwait(false);
    }
}

using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Features.Api;

/// <summary>REST-API für Ledger-Verifikation.</summary>
[Route("api/[controller]")]
[ApiController]
public class LedgerController(ILedgerVerificationService ledgerVerificationService) : ControllerBase
{
    /// <summary>Verifikation auslösen.</summary>
    [HttpPost("verify")]
    public async Task<LedgerVerificationDto> Verify([FromQuery] string triggerType = "OnDemand")
    {
        return await ledgerVerificationService.VerifyAsync(triggerType).ConfigureAwait(false);
    }

    /// <summary>Letzte Verifikationen abrufen.</summary>
    [HttpGet("verification")]
    public async Task<IReadOnlyList<LedgerVerificationDto>> GetRecent([FromQuery] int limit = 20)
    {
        return await ledgerVerificationService.GetRecentAsync(limit).ConfigureAwait(false);
    }
}

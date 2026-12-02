using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Features.Api;

/// <summary>REST-API für überwachte Freigaben.</summary>
[Route("api/[controller]")]
[ApiController]
public class SharesController(IShareStore shareStore) : ControllerBase
{
    /// <summary>Alle Freigaben abrufen.</summary>
    [HttpGet]
    public async Task<IReadOnlyList<MonitoredShareDto>> GetShares()
    {
        return await shareStore.GetAllAsync().ConfigureAwait(false);
    }

    /// <summary>Einzelne Freigabe abrufen.</summary>
    [HttpGet("{id}")]
    public async Task<ActionResult<MonitoredShareDto>> GetShare(int id)
    {
        var share = await shareStore.GetByIdAsync(id).ConfigureAwait(false);
        return share is null ? NotFound() : Ok(share);
    }

    /// <summary>Freigaben eines Servers abrufen.</summary>
    [HttpGet("server/{serverId}")]
    public async Task<IReadOnlyList<MonitoredShareDto>> GetSharesByServer(int serverId)
    {
        return await shareStore.GetByServerIdAsync(serverId).ConfigureAwait(false);
    }

    /// <summary>Neue Freigabe erstellen.</summary>
    [HttpPost]
    public async Task<ActionResult<MonitoredShareDto>> CreateShare([FromBody] CreateShareDto dto)
    {
        var share = await shareStore.CreateAsync(dto).ConfigureAwait(false);
        return CreatedAtAction(nameof(GetShare), new { id = share.Id }, share);
    }

    /// <summary>Freigabe aktualisieren.</summary>
    [HttpPut("{id}")]
    public async Task<IActionResult> UpdateShare(int id, [FromBody] UpdateShareDto dto)
    {
        await shareStore.UpdateAsync(id, dto).ConfigureAwait(false);
        return Ok();
    }

    /// <summary>Freigabe deaktivieren (soft delete).</summary>
    [HttpDelete("{id}")]
    public async Task<IActionResult> DeleteShare(int id)
    {
        await shareStore.DeleteAsync(id).ConfigureAwait(false);
        return Ok();
    }
}

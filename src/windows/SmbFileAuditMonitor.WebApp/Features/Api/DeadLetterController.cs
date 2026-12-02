using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Features.Api;

/// <summary>REST-API für Dead-Letter-Verwaltung (Wiedergabe/Verwerfen).</summary>
[Route("api/[controller]")]
[ApiController]
public class DeadLetterController(IDeadLetterStore deadLetterStore) : ControllerBase
{
    /// <summary>Ausstehende Dead-Letter-Einträge abrufen.</summary>
    [HttpGet]
    public async Task<IReadOnlyList<DeadLetterEvent>> GetPending()
    {
        return await deadLetterStore.GetPendingAsync().ConfigureAwait(false);
    }

    /// <summary>Einen Dead-Letter-Eintrag abrufen.</summary>
    [HttpGet("{id}")]
    public async Task<ActionResult<DeadLetterEvent>> GetDeadLetter(long id)
    {
        var dl = await deadLetterStore.GetByIdAsync(id).ConfigureAwait(false);
        return dl is null ? NotFound() : Ok(dl);
    }

    /// <summary>Einen Dead-Letter-Eintrag wiedergeben.</summary>
    [HttpPost("{id}/replay")]
    public async Task<IActionResult> Replay(long id)
    {
        await deadLetterStore.ReplayAsync(id).ConfigureAwait(false);
        return Ok();
    }

    /// <summary>Alle ausstehenden Dead-Letter-Einträge wiedergeben.</summary>
    [HttpPost("replay-all")]
    public async Task<IActionResult> ReplayAll()
    {
        var pending = await deadLetterStore.GetPendingAsync().ConfigureAwait(false);
        foreach (var dl in pending)
        {
            await deadLetterStore.ReplayAsync(dl.Id).ConfigureAwait(false);
        }
        return Ok();
    }

    /// <summary>Einen Dead-Letter-Eintrag verwerfen.</summary>
    [HttpPost("{id}/discard")]
    public async Task<IActionResult> Discard(long id)
    {
        await deadLetterStore.DiscardAsync(id).ConfigureAwait(false);
        return Ok();
    }
}

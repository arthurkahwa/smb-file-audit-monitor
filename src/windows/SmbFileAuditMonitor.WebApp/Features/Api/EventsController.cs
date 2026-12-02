using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Features.Api;

/// <summary>REST-API für Audit-Events.</summary>
[Route("api/[controller]")]
[ApiController]
public class EventsController(IEventStore eventStore) : ControllerBase
{
    /// <summary>Events mit Filtern und Paginierung abfragen.</summary>
    [HttpGet]
    public async Task<ActionResult<PaginatedList<FileAuditEventDto>>> GetEvents([FromQuery] AuditFilterDto filter)
    {
        var result = await eventStore.QueryAsync(filter).ConfigureAwait(false);
        Response.Headers.Append("X-Total-Count", result.TotalCount.ToString());
        Response.Headers.Append("X-Page", filter.Page.ToString());
        Response.Headers.Append("X-Page-Size", filter.PageSize.ToString());
        Response.Headers.Append("X-Total-Pages", result.TotalPages.ToString());
        return Ok(result);
    }

    /// <summary>Einzelnes Event abrufen.</summary>
    [HttpGet("{id}")]
    public async Task<ActionResult<FileAuditEventDto>> GetEvent(long id)
    {
        var evt = await eventStore.GetByIdAsync(id).ConfigureAwait(false);
        return evt is null ? NotFound() : Ok(evt);
    }
}

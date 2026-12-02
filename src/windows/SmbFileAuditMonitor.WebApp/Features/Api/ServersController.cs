using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Dtos;
using SmbFileAuditMonitor.WebApp.Services;

namespace SmbFileAuditMonitor.WebApp.Features.Api;

/// <summary>REST-API für Überwachungsserver.</summary>
[Route("api/[controller]")]
[ApiController]
public class ServersController(IServerStore serverStore) : ControllerBase
{
    /// <summary>Alle Server abrufen, including Gesundheitsstatus.</summary>
    [HttpGet]
    public async Task<IReadOnlyList<MonitoredServerDto>> GetServers()
    {
        return await serverStore.GetAllAsync().ConfigureAwait(false);
    }

    /// <summary>Einzelnen Server abrufen.</summary>
    [HttpGet("{id}")]
    public async Task<ActionResult<MonitoredServerDto>> GetServer(int id)
    {
        var server = await serverStore.GetByIdAsync(id).ConfigureAwait(false);
        return server is null ? NotFound() : Ok(server);
    }

    /// <summary>Herzschlag eines Watchers aktualisieren.</summary>
    [HttpPost("heartbeat")]
    public async Task<IActionResult> Heartbeat([FromBody] ServerHeartbeatDto dto)
    {
        if (string.IsNullOrWhiteSpace(dto.InstanceId))
            return BadRequest("InstanceId ist erforderlich.");

        await serverStore.UpsertHeartbeatAsync(dto).ConfigureAwait(false);
        return Ok();
    }

    /// <summary>Server-Einstellungen aktualisieren.</summary>
    [HttpPut("{id}")]
    public async Task<IActionResult> UpdateServer(int id, [FromBody] UpdateServerDto dto)
    {
        await serverStore.UpdateAsync(id, dto).ConfigureAwait(false);
        return Ok();
    }
}

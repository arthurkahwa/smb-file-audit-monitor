using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Models;

namespace SmbFileAuditMonitor.WebApp.Servers;

/// <summary>
/// Änderungen an Servern und Freigaben; jede erfolgreiche Änderung schreibt in derselben Transaktion einen Eintrag ins
/// <c>AppAuditLog</c> (wer, was, welches Objekt). Das Ledger wird nie berührt.
/// </summary>
public sealed class EfServerAdmin(FileAuditReadDbContext db) : IServerAdmin
{
    /// <inheritdoc />
    public async Task<bool> UpdateServerAsync(int id, UpdateServerDto dto, string actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(dto);
        await using var tx = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        var q = db.MonitoredServers.Where(s => s.Id == id);
        var changed = await q.ExecuteUpdateAsync(set => set
            .SetProperty(s => s.DisplayName, s => dto.DisplayName ?? s.DisplayName)
            .SetProperty(s => s.IsEnabled, s => dto.IsEnabled ?? s.IsEnabled), cancellationToken).ConfigureAwait(false);
        if (changed == 0)
        {
            return false;
        }

        await LogAsync(actor, "ServerUpdated", "Server", id, new { dto.DisplayName, dto.IsEnabled }, cancellationToken).ConfigureAwait(false);
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <inheritdoc />
    public async Task<bool> UpdateShareAsync(int id, UpdateShareDto dto, string actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(dto);
        await using var tx = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        var q = db.MonitoredShares.Where(s => s.Id == id);
        var changed = await q.ExecuteUpdateAsync(set => set
            .SetProperty(s => s.DisplayName, s => dto.DisplayName ?? s.DisplayName)
            .SetProperty(s => s.IsEnabled, s => dto.IsEnabled ?? s.IsEnabled)
            .SetProperty(s => s.EnableReadAuditing, s => dto.EnableReadAuditing ?? s.EnableReadAuditing), cancellationToken).ConfigureAwait(false);
        if (changed == 0)
        {
            return false;
        }

        await LogAsync(actor, "ShareUpdated", "Share", id, new { dto.DisplayName, dto.IsEnabled, dto.EnableReadAuditing }, cancellationToken).ConfigureAwait(false);
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    private async Task LogAsync(string actor, string action, string resourceType, int id, object detail, CancellationToken ct)
    {
        db.AppAuditLog.Add(new AppAuditLogEntry
        {
            ActorName = actor.Length > 256 ? actor[..256] : actor,
            Action = action,
            ResourceType = resourceType,
            ResourceId = id.ToString(System.Globalization.CultureInfo.InvariantCulture),
            Detail = JsonSerializer.Serialize(detail),
            Result = "Success",
        });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
    }
}

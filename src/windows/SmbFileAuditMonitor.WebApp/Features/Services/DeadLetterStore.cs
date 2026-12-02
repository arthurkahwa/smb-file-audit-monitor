using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Dead-Letter-Datenbankzugriff mit Wiedergabe-Unterstützung.</summary>
public sealed class DeadLetterStore(AuditDbContext context) : IDeadLetterStore
{
    public async Task<IReadOnlyList<DeadLetterEvent>> GetPendingAsync()
    {
        return (await context.DeadLetterEvents
            .Where(d => d.Status == "Pending")
            .OrderByDescending(d => d.CapturedOn)
            .ToListAsync().ConfigureAwait(false)).AsReadOnly();
    }

    public async Task<DeadLetterEvent?> GetByIdAsync(long id)
    {
        return await context.DeadLetterEvents.FindAsync(id).ConfigureAwait(false);
    }

    public async Task<DeadLetterEvent> ReplayAsync(long id, string? newPayload = null)
    {
        var deadLetter = await context.DeadLetterEvents.FindAsync(id).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Dead-Letter-Eintrag {id} nicht gefunden.");

        deadLetter.Status = "Replayed";
        deadLetter.ResolvedOn = DateTime.UtcNow;
        if (newPayload is not null)
            deadLetter.RawPayloadJson = newPayload;

        await context.SaveChangesAsync().ConfigureAwait(false);
        return deadLetter;
    }

    public async Task DiscardAsync(long id)
    {
        var deadLetter = await context.DeadLetterEvents.FindAsync(id).ConfigureAwait(false);
        if (deadLetter is null) return;

        deadLetter.Status = "Discarded";
        deadLetter.ResolvedOn = DateTime.UtcNow;
        await context.SaveChangesAsync().ConfigureAwait(false);
    }
}

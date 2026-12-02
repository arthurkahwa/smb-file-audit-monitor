namespace SmbFileAuditMonitor.Shared.Ledger;

/// <summary>
/// Erzeugt einen Ledger-Digest und legt ihn mit Zeitstempel im Digest-Speicher (WORM-Share) ab (Spec 0.6.3).
/// Die Datei-E/A passiert in .NET, nie in T-SQL.
/// </summary>
public sealed class LedgerDigestPublisher(ILedgerDigestSource source, IDigestStore store, TimeProvider clock)
{
    /// <summary>Erzeugt und speichert einen Digest; liefert den Ablageort.</summary>
    public async Task<string> PublishAsync(CancellationToken ct)
    {
        var json = await source.GenerateAsync(ct).ConfigureAwait(false);
        return await store.WriteAsync(clock.GetUtcNow().UtcDateTime, json, ct).ConfigureAwait(false);
    }
}

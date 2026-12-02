namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>
/// Reine Replay-Logik für den Hub: Der Client meldet die zuletzt gesehene Ledger-Id; der Server liefert verpasste Zeilen
/// nach, solange es höchstens <c>maxReplay</c> sind. Sonst (oder ohne bekannte Position) soll der Client über REST neu laden.
/// </summary>
public static class GapReplay
{
    /// <summary>Ermittelt die Nachlieferung für <paramref name="lastSeenId"/>.</summary>
    public static async Task<ReplayResult> ReplayAsync(
        long lastSeenId, ILedgerTail tail, DateTime visibleUntilUtc, int maxReplay, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(tail);
        ArgumentOutOfRangeException.ThrowIfNegative(lastSeenId);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxReplay, 1);

        if (lastSeenId == 0)
        {
            return await RefetchAsync(tail, cancellationToken).ConfigureAwait(false);
        }

        // Eine Zeile mehr lesen: so ist „genau am Limit“ von „darüber“ unterscheidbar, ohne unbegrenzt zu laden
        var rows = await tail.ReadAfterAsync(lastSeenId, maxReplay + 1, visibleUntilUtc, cancellationToken).ConfigureAwait(false);
        if (rows.Count > maxReplay)
        {
            return await RefetchAsync(tail, cancellationToken).ConfigureAwait(false);
        }

        var latestId = rows.Count > 0 ? rows[^1].Id : lastSeenId;
        return new ReplayResult(ReplayStatus.Replayed, rows, latestId);
    }

    private static async Task<ReplayResult> RefetchAsync(ILedgerTail tail, CancellationToken cancellationToken) =>
        new(ReplayStatus.RefetchRequired, [], await tail.GetMaxIdAsync(cancellationToken).ConfigureAwait(false));
}

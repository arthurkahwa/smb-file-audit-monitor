using Microsoft.Extensions.Options;

namespace SmbFileAuditMonitor.WebApp.Hosting;

/// <summary>
/// Wartezeit, die sich nach dem aktuellen Optionsstand richtet (Issue #43): ändert sich das Intervall während des Wartens
/// (z. B. über die Einstellungsseite), wird das Ziel ab <c>since</c> neu berechnet, ohne Neustart des Dienstes.
/// </summary>
public static class OptionsAwareDelay
{
    /// <summary>Wartet bis <paramref name="since"/> + Intervall oder bis zu einer Anforderung.</summary>
    /// <param name="monitor">Optionsquelle.</param>
    /// <param name="interval">Intervall aus dem jeweiligen Stand.</param>
    /// <param name="since">Bezugszeitpunkt.</param>
    /// <param name="time">Uhr.</param>
    /// <param name="request">Optionale Anforderung, die das Warten vorzeitig beendet.</param>
    /// <param name="onDue">Meldet jedes (neu) berechnete Ziel.</param>
    /// <param name="cancellationToken">Abbruch.</param>
    /// <returns><c>true</c>, wenn die Anforderung das Warten beendet hat.</returns>
    public static async Task<bool> WaitAsync<T>(
        IOptionsMonitor<T> monitor,
        Func<T, TimeSpan> interval,
        DateTimeOffset since,
        TimeProvider time,
        Func<CancellationToken, Task>? request,
        Action<DateTimeOffset>? onDue,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(monitor);
        ArgumentNullException.ThrowIfNull(interval);
        ArgumentNullException.ThrowIfNull(time);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var requested = request?.Invoke(cts.Token) ?? Task.Delay(Timeout.Infinite, cts.Token);
        try
        {
            while (true)
            {
                var changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var registration = monitor.OnChange((_, _) => changed.TrySetResult());
                var due = since + interval(monitor.CurrentValue);
                onDue?.Invoke(due);
                var remaining = due - time.GetUtcNow();
                if (remaining <= TimeSpan.Zero)
                    return false;

                using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
                var delay = Task.Delay(remaining, time, delayCts.Token);
                var first = await Task.WhenAny(delay, changed.Task, requested).ConfigureAwait(false);
                await delayCts.CancelAsync().ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                if (first == requested)
                    return true;
                if (first == delay)
                    return false;
                // geänderte Optionen: Ziel neu berechnen
            }
        }
        finally
        {
            await cts.CancelAsync().ConfigureAwait(false);
        }
    }
}

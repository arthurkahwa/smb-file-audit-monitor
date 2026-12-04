using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Telemetry;

namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>
/// Kern des Live-Feeds: verfolgt die höchste ausgelieferte Ledger-Id (Wasserzeichen) und liefert pro Lauf höchstens
/// einen begrenzten Batch neuer Zeilen. Das Wasserzeichen rückt erst nach erfolgreichem Senden vor
/// (at-least-once; Clients entdoppeln über die Id).
/// </summary>
public sealed class LedgerTailer
{
    private readonly Func<EventFeedOptions> _options;
    private readonly TimeProvider _time;
    private bool _initialized;

    /// <summary>Erzeugt den Tailer.</summary>
    public LedgerTailer(IOptions<EventFeedOptions> options, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        var fixedOptions = options.Value;
        _options = () => fixedOptions;
        _time = time;
    }

    /// <summary>Erzeugt den Tailer mit veränderlichen Optionen; jeder Lauf liest den aktuellen Stand (#43).</summary>
    public LedgerTailer(Func<EventFeedOptions> options, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        _options = options;
        _time = time;
    }

    /// <summary>Höchste bereits ausgelieferte (oder beim Start vorhandene) Ledger-Id.</summary>
    public long Watermark { get; private set; }

    /// <summary>
    /// Ein Lauf. Der erste Lauf setzt nur das Wasserzeichen auf die aktuelle Höchst-Id (keine Historie senden).
    /// Gibt die Zahl gesendeter Zeilen zurück; ein voller Batch bedeutet „sofort erneut“.
    /// </summary>
    public async Task<int> PollAsync(
        ILedgerTail tail, Func<IReadOnlyList<EventDto>, CancellationToken, Task> publish, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(tail);
        ArgumentNullException.ThrowIfNull(publish);

        if (!_initialized)
        {
            Watermark = await tail.GetMaxIdAsync(cancellationToken).ConfigureAwait(false);
            _initialized = true;
            return 0;
        }

        var options = _options().Normalized();
        var visibleUntil = _time.GetUtcNow().UtcDateTime.AddMilliseconds(-options.SettleMs);
        var rows = await tail.ReadAfterAsync(Watermark, options.BatchSize, visibleUntil, cancellationToken).ConfigureAwait(false);
        if (rows.Count == 0)
        {
            return 0;
        }

        // Spec 8.3: Abschnitt „Benachrichtigung → SignalR“; nur die Anzahl als Tag, keine Pfade oder Identitäten
        using (var span = AuditTelemetry.Source.StartActivity("eventfeed.publish"))
        {
            span?.SetTag("event.count", rows.Count);
            await publish(rows, cancellationToken).ConfigureAwait(false);
        }

        Watermark = rows[^1].Id;
        return rows.Count;
    }
}

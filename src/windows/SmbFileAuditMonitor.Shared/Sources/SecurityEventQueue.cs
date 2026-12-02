using System.Runtime.CompilerServices;
using System.Threading.Channels;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;

namespace SmbFileAuditMonitor.Shared.Sources;

/// <summary>
/// Empfänger für jedes Parse-Ergebnis des Security-Logs: <see cref="FileAccessParsed"/> (RecordId-Lückenerkennung,
/// #19), <see cref="ShareAccessParsed"/> (5145-Anreicherung) und <see cref="ParseFailed"/> (Dead-Letter).
/// </summary>
/// <remarks>Wird synchron im Callback-Thread aufgerufen. Ergebnisse können Klaridentität enthalten (nur im Speicher
/// verarbeiten, nie loggen).</remarks>
public interface ISecurityEventObserver
{
    /// <summary>Meldet ein Ergebnis, bevor ein Dateizugriff an die Korrelation weitergereicht wird.</summary>
    void OnParsed(SecurityEventParseResult result);
}

/// <summary>Weitergereichter Dateizugriff mit der Leseposition im Protokoll (unter Windows ein <c>EventBookmark</c>).</summary>
/// <param name="Event">Ereignis für die Correlation-Engine.</param>
/// <param name="Position">Position des Ereignisses; ermöglicht nach einem Neustart der Quelle das Fortsetzen hinter
/// dem zuletzt an die Pipeline gelieferten Ereignis.</param>
public sealed record PositionedSecurityEvent(SecurityAuditEvent Event, object? Position);

/// <summary>
/// Begrenzter Puffer zwischen <c>EventLogWatcher</c>-Callback und Pipeline. Anders als beim FileSystemWatcher wird
/// hier gewartet statt verworfen: das Security-Log selbst ist der durable Puffer, der Callback darf blockieren
/// (Backpressure, Spec 3b.7).
/// </summary>
public sealed class SecurityEventQueue
{
    private readonly ISecurityEventParser _parser;
    private readonly ISecurityEventObserver _observer;
    private readonly Channel<PositionedSecurityEvent> _channel;
    private int _completed;

    /// <summary>Erzeugt den Puffer.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="capacity"/> ist kleiner als 1.</exception>
    public SecurityEventQueue(ISecurityEventParser parser, int capacity, ISecurityEventObserver observer)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        _parser = parser ?? throw new ArgumentNullException(nameof(parser));
        _observer = observer ?? throw new ArgumentNullException(nameof(observer));
        _channel = Channel.CreateBounded<PositionedSecurityEvent>(new BoundedChannelOptions(capacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false,
        });
    }

    /// <summary>Parst ein Ereignis-XML und reicht Dateizugriffe weiter; wartet bei vollem Puffer.</summary>
    /// <returns>Abgeschlossen, sobald das Ereignis angenommen (oder nach Abschluss ignoriert) wurde.</returns>
    public ValueTask PostAsync(string eventXml, CancellationToken ct) => PostAsync(eventXml, null, ct);

    /// <summary>Wie <see cref="PostAsync(string, CancellationToken)"/>, mit Leseposition des Ereignisses.</summary>
    public async ValueTask PostAsync(string eventXml, object? position, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(eventXml);
        if (Volatile.Read(ref _completed) != 0)
            return;

        var result = _parser.Parse(eventXml);
        _observer.OnParsed(result);
        if (result is not FileAccessParsed access)
            return;

        try
        {
            await _channel.Writer.WriteAsync(new PositionedSecurityEvent(access.Event, position), ct).ConfigureAwait(false);
        }
        catch (ChannelClosedException) when (Volatile.Read(ref _completed) != 0)
        {
            // Während des Wartens abgeschlossen (Herunterfahren); das Ereignis bleibt im Security-Log.
        }
    }

    /// <summary>Synchrone Variante für den Callback-Thread des <c>EventLogWatcher</c>; blockiert bei vollem Puffer.</summary>
    public void Post(string eventXml, CancellationToken ct) => Post(eventXml, null, ct);

    /// <summary>Wie <see cref="Post(string, CancellationToken)"/>, mit Leseposition des Ereignisses.</summary>
    public void Post(string eventXml, object? position, CancellationToken ct) =>
        PostAsync(eventXml, position, ct).AsTask().GetAwaiter().GetResult();

    /// <summary>Beendet den Puffer mit <paramref name="error"/>; der Leser erhält die Ausnahme (Neustart der Quelle).</summary>
    public void Fail(Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        if (Interlocked.Exchange(ref _completed, 1) == 0)
            _channel.Writer.TryComplete(error);
    }

    /// <summary>Beendet den Puffer regulär.</summary>
    public void Complete()
    {
        if (Interlocked.Exchange(ref _completed, 1) == 0)
            _channel.Writer.TryComplete();
    }

    /// <summary>Liefert alle Ereignisse bis zum Abschluss; nach <see cref="Fail"/> wird dessen Ausnahme geworfen.</summary>
    public async IAsyncEnumerable<SecurityAuditEvent> ReadAllAsync([EnumeratorCancellation] CancellationToken ct)
    {
        await foreach (var item in _channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            yield return item.Event;
    }

    /// <summary>Wie <see cref="ReadAllAsync"/>, mit Leseposition je Ereignis.</summary>
    public IAsyncEnumerable<PositionedSecurityEvent> ReadPositionedAsync(CancellationToken ct) => _channel.Reader.ReadAllAsync(ct);
}

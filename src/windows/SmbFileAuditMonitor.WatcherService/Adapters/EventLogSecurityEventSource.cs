using System.Diagnostics.Eventing.Reader;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// <see cref="ISecurityEventSource"/> über ein <see cref="EventLogWatcher"/>-Abonnement (push, Spec 3b.7) auf das
/// lokale Security-Log, gefiltert auf 4656/4660/4663/4670 und optional 5145.
/// </summary>
/// <remarks>
/// <para>Nach einem Neustart durch die Pipeline setzt die Quelle hinter dem zuletzt gelieferten Dateizugriff fort
/// (Bookmark im Speicher). Ereignisse ohne Weitergabe (5145, Parserfehler) können dabei erneut beim Beobachter
/// ankommen. Über Prozessneustarts hinweg schließt die Reconciliation (#19) die Lücke.</para>
/// <para>Lesen des Security-Logs erfordert LocalSystem oder Mitgliedschaft in „Event Log Readers“.</para>
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class EventLogSecurityEventSource : ISecurityEventSource
{
    /// <summary>Standardkapazität des Puffers zur Pipeline.</summary>
    public const int DefaultQueueCapacity = 10_000;

    private readonly ISecurityEventParser _parser;
    private readonly ISecurityEventObserver _observer;
    private readonly bool _includeShareAccess;
    private readonly int _queueCapacity;
    private readonly ISourceStartObserver? _started;
    private readonly string _key;
    private EventBookmark? _bookmark;
    private EventBookmark? _startBookmark;
    private bool _startSet;
    private LogClearGuard? _clearGuard;

    /// <summary>Erzeugt die Quelle; das Abonnement entsteht erst beim Lesen.</summary>
    /// <param name="parser">Parser für das Ereignis-XML.</param>
    /// <param name="observer">Erhält jedes Parse-Ergebnis (Lückenerkennung, 5145, Dead-Letter).</param>
    /// <param name="includeShareAccess">Ob 5145 mit abonniert wird.</param>
    /// <param name="queueCapacity">Kapazität des Puffers zur Pipeline.</param>
    /// <param name="started">Erhält nach jedem Aktivieren des Abonnements die Meldung, dass die Quelle live ist (#42).</param>
    /// <param name="key">Schlüssel der Quelle für <paramref name="started"/>.</param>
    public EventLogSecurityEventSource(ISecurityEventParser parser, ISecurityEventObserver observer, bool includeShareAccess = false,
        int queueCapacity = DefaultQueueCapacity, ISourceStartObserver? started = null, string key = "security")
    {
        _started = started;
        _key = key;
        ArgumentOutOfRangeException.ThrowIfLessThan(queueCapacity, 1);
        _parser = parser ?? throw new ArgumentNullException(nameof(parser));
        _observer = observer ?? throw new ArgumentNullException(nameof(observer));
        _includeShareAccess = includeShareAccess;
        _queueCapacity = queueCapacity;
    }

    /// <inheritdoc />
    public async IAsyncEnumerable<SecurityAuditEvent> ReadAsync([EnumeratorCancellation] CancellationToken ct)
    {
        var queue = new SecurityEventQueue(_parser, _queueCapacity, _observer);
        using var stopping = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var token = stopping.Token;

        void OnRecord(object? sender, EventRecordWrittenEventArgs e)
        {
            if (e.EventException is not null)
            {
                queue.Fail(e.EventException);
                return;
            }
            using var record = e.EventRecord;
            if (record is null)
                return;
            if (record.Id == SecurityEventQuery.LogClearedEventId)
            {
                if (_clearGuard is not { } guard || record.TimeCreated is not { } created
                    || !guard.ShouldReset(created.ToUniversalTime()))
                    return;
                // Protokoll gelöscht: RecordIds beginnen neu, alte Grenze und Bookmark sind ungültig. Neustart hinter dem
                // 1102-Eintrag selbst (erster des neuen Protokolls) inklusive bereits geschriebener Einträge, ohne Lücke.
                Volatile.Write(ref _bookmark, null);
                Volatile.Write(ref _startBookmark, record.Bookmark);
                _startSet = true;
                _started?.OnLiveBoundary(record.RecordId ?? 0);
                queue.Fail(new InvalidOperationException("Security-Protokoll wurde gelöscht"));
                return;
            }
            try
            {
                // Blockiert bei vollem Puffer: das Security-Log ist der durable Puffer (Backpressure)
                queue.Post(record.ToXml(), record.Bookmark, token);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                // Herunterfahren; das Ereignis wird nach dem Neustart ab dem Bookmark erneut gelesen
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Nie aus dem Callback werfen (würde den Prozess beenden); Neustart über die Pipeline
                queue.Fail(ex);
            }
        }

        // Erstes Abonnement (#64): Logende ermitteln und dahinter inklusive bereits geschriebener Einträge lesen. So gibt es
        // zwischen Reconciliation (bis zu dieser Grenze) und Live weder Lücke noch Überlappung, auch nicht für verzögert
        // geschriebene Einträge mit älterem Zeitstempel. Die Grenze ist ein Bookmark, kein RecordId-Filter: Ein
        // Abonnement mit EventRecordID im XPath liefert keine neuen Ereignisse (gemessen auf util01).
        // Ein Neustart ohne Bookmark verwendet dieselbe Grenze weiter (sonst entstünde eine Lücke zur Reconciliation).
        if (!_startSet)
        {
            var (boundary, recordId) = NewestRecord(ct);
            Volatile.Write(ref _startBookmark, boundary);
            _startSet = true;
            if (recordId is { } id)
                _started?.OnLiveBoundary(id);
        }
        var resumeFrom = Volatile.Read(ref _bookmark);
        var startFrom = resumeFrom ?? Volatile.Read(ref _startBookmark);
        _clearGuard ??= new LogClearGuard(DateTime.UtcNow);
        var query = new EventLogQuery(SecurityEventQuery.LogName, PathType.LogName,
            SecurityEventQuery.Build(_includeShareAccess, includeLogCleared: true));
        // Mit Bookmark alle Einträge dahinter (auch bereits geschriebene); ohne (leeres Protokoll) nur neue Ereignisse
        using var watcher = new EventLogWatcher(query, startFrom, readExistingEvents: startFrom is not null);
        watcher.EventRecordWritten += OnRecord;
        try
        {
            watcher.Enabled = true;
            _started?.OnStarted(CaptureSourceKind.Security, _key, resumed: resumeFrom is not null);
            await foreach (var item in queue.ReadPositionedAsync(ct).ConfigureAwait(false))
            {
                if (item.Position is EventBookmark bookmark)
                    Volatile.Write(ref _bookmark, bookmark);
                yield return item.Event;
            }
        }
        finally
        {
            await stopping.CancelAsync().ConfigureAwait(false);
            watcher.Enabled = false;
            watcher.EventRecordWritten -= OnRecord;
            queue.Complete();
        }
    }

    /// <summary>Bookmark und RecordId des neuesten Eintrags im Security-Log (beliebiger Typ); <c>null</c> bei leerem Log.</summary>
    private static (EventBookmark? Bookmark, long? RecordId) NewestRecord(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        using var reader = new EventLogReader(
            new EventLogQuery(SecurityEventQuery.LogName, PathType.LogName, "*") { ReverseDirection = true });
        using var record = reader.ReadEvent();
        return (record?.Bookmark, record?.RecordId);
    }
}

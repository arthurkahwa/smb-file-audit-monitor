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

        var query = new EventLogQuery(SecurityEventQuery.LogName, PathType.LogName, SecurityEventQuery.Build(_includeShareAccess));
        var resumeFrom = Volatile.Read(ref _bookmark);
        using var watcher = new EventLogWatcher(query, resumeFrom, readExistingEvents: resumeFrom is not null);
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
}

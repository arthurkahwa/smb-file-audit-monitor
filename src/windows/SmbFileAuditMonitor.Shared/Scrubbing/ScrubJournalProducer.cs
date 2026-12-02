using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.Shared.Scrubbing;

/// <summary>Grenzen des <see cref="ScrubJournalProducer"/>.</summary>
public sealed class ScrubJournalProducerOptions
{
    /// <summary>Größte Zahl gepufferter, noch nicht geschriebener Einträge; darüber wird verworfen (blockiert nur das Wasserzeichen).</summary>
    public int MaxBuffered { get; init; } = 200_000;

    /// <summary>Größte Lücke, die als Rauschen gefüllt wird; größere bleiben offen (fail-closed).</summary>
    public int MaxGapFill { get; init; } = 1_000_000;

    /// <summary>Größte Zahl noch ungeprüfter Lücken; weitere bleiben offen (fail-closed).</summary>
    public int MaxPendingGaps { get; init; } = 10_000;
}

/// <summary>
/// Erzeuger des Scrub-Journals (#25, #42). Ein Eintrag entsteht erst, wenn feststeht, was aus dem Security-Log-Eintrag
/// geworden ist:
/// <list type="bullet">
/// <item><see cref="ScrubRecordClass.Ledger"/> mit EventKey, sobald das daraus korrelierte Ereignis dauerhaft im Spool liegt
/// (<see cref="ISpoolObserver.OnSpooled"/>), auch für per Reconciliation nachgespielte Einträge.</item>
/// <item><see cref="ScrubRecordClass.Noise"/> für Ereignisse außerhalb überwachter Freigaben und für 5145.</item>
/// <item><see cref="ScrubRecordClass.Noise"/> für RecordId-Lücken (vom gefilterten Abonnement übersprungen bzw. beim
/// Nachspielen nicht gelesen) nur dann, wenn <see cref="IFileSystemRecordCounter"/> beim nächsten
/// <see cref="FlushAsync"/> bestätigt, dass die Lücke kein ungelesenes Dateisystem-Ereignis (4656/4660/4663/4670)
/// enthält.</item>
/// </list>
/// Nicht journalisiert werden Parserfehler, verworfene Ereignisse und unbestätigte Lücken: ihre RecordIds bleiben offen
/// und halten das Wasserzeichen an (fail-closed, nie Verlust). Eine Sitzung endet mit jedem Abonnement ohne Bookmark und
/// mit jedem Ergebnis ohne RecordId; die Lücke zur vorigen Sitzung wird nur über <see cref="MarkReplayed"/> nach
/// vollständiger Reconciliation geschlossen.
/// Enthält nie Identitäten; thread-sicher.
/// </summary>
public sealed class ScrubJournalProducer : ISecurityEventObserver, ISpoolObserver, IDisposable
{
    private readonly IScrubJournalWriter _writer;
    private readonly IFileSystemRecordCounter? _counter;
    private readonly ScrubJournalProducerOptions _options;
    private readonly Lock _lock = new();
    private readonly SemaphoreSlim _flushGate = new(1, 1);
    private List<ScrubJournalEntry> _buffer = [];
    private List<GapFill> _gaps = [];
    private long? _last;
    private long? _sessionFirst;
    private long _dropped;
    private long _skippedGaps;

    /// <summary>Erzeugt den Erzeuger.</summary>
    /// <param name="counter">Bestätigt Lücken; ohne Zähler bleibt jede Lücke offen.</param>
    public ScrubJournalProducer(IScrubJournalWriter writer, IFileSystemRecordCounter? counter, ScrubJournalProducerOptions? options = null)
    {
        _writer = writer ?? throw new ArgumentNullException(nameof(writer));
        _counter = counter;
        _options = options ?? new ScrubJournalProducerOptions();
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(_options.MaxBuffered);
        ArgumentOutOfRangeException.ThrowIfNegative(_options.MaxGapFill);
        ArgumentOutOfRangeException.ThrowIfNegative(_options.MaxPendingGaps);
    }

    /// <summary>Gepufferte, noch nicht geschriebene Einträge.</summary>
    public int Pending
    {
        get
        {
            lock (_lock)
                return _buffer.Count;
        }
    }

    /// <summary>Wegen vollen Puffers verworfene Einträge (deren RecordIds bleiben offen).</summary>
    public long Dropped => Interlocked.Read(ref _dropped);

    /// <summary>Offen gelassene Lücken: zu groß, nicht bestätigt oder nicht prüfbar.</summary>
    public long SkippedGaps => Interlocked.Read(ref _skippedGaps);

    /// <summary>
    /// Meldet den Beginn eines Live-Abonnements. Ohne Fortsetzung ab Bookmark (<paramref name="resumed"/> = <c>false</c>)
    /// ist unbekannt, was seit dem letzten gesehenen Eintrag geschah: die Sitzung beginnt neu, nichts wird überbrückt.
    /// </summary>
    public void OnSubscribed(bool resumed)
    {
        if (resumed)
            return;
        lock (_lock)
        {
            _last = null;
            _sessionFirst = null;
        }
    }

    /// <inheritdoc />
    public void OnParsed(SecurityEventParseResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var (recordId, timestamp) = result switch
        {
            FileAccessParsed a => ((long?)a.RecordId, (DateTime?)a.Event.Timestamp),
            ShareAccessParsed s => (s.RecordId, s.Timestamp),
            ParseFailed f => (f.RecordId, null),
            _ => (null, null),
        };
        if (recordId is not { } id)
        {
            // Position im Protokoll unbekannt: die nächste RecordId darf nichts überbrücken
            lock (_lock)
                _last = null;
            return;
        }

        lock (_lock)
        {
            if (_last is { } previous && id < previous)
            {
                // RecordId rückläufig: Protokoll geleert oder zurückgesetzt. Vorgemerkte Lücken beziehen sich auf nicht mehr
                // vorhandene Einträge und bleiben offen; die Sitzung beginnt neu.
                Interlocked.Add(ref _skippedGaps, _gaps.Count);
                _gaps = [];
                _last = null;
                _sessionFirst = null;
            }
            if (_last is { } last && id > last + 1)
                EnqueueGapLocked(new GapFill(last + 1, id - 1, Utc(timestamp ?? DateTime.UtcNow), Empty, Empty));
            if (_last is null || id > _last)
                _last = id;
            _sessionFirst ??= id;
            if (result is ShareAccessParsed share)
                AddLocked(new ScrubJournalEntry(id, Utc(share.Timestamp), ScrubRecordClass.Noise, null));
        }
    }

    /// <inheritdoc />
    public void OnSpooled(CorrelatedEvent e, PendingAuditEvent spooled)
    {
        ArgumentNullException.ThrowIfNull(e);
        ArgumentNullException.ThrowIfNull(spooled);
        Add(e, ScrubRecordClass.Ledger, spooled.EventKey);
    }

    /// <inheritdoc />
    public void OnOutOfScope(CorrelatedEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        Add(e, ScrubRecordClass.Noise, null);
    }

    /// <summary>
    /// Schließt nach vollständiger Reconciliation (alle Freigaben erfolgreich) den nachgespielten Bereich
    /// (<paramref name="afterRecordId"/>, <paramref name="upToRecordId"/>] und die Lücke bis zum ersten Eintrag der
    /// laufenden Live-Sitzung. Sofort Rauschen werden nur die positiv als fremd erkannten Dateiereignisse
    /// (<paramref name="outOfScopeFileRecords"/>); die übrigen RecordIds außer <paramref name="inScopeFileRecords"/> (nur
    /// Ledger) erst, wenn der Zähler bestätigt, dass der Bereich keine weiteren Dateiereignisse enthält als die gelesenen
    /// (Parserfehler und unbekannte Einträge bleiben so offen).
    /// </summary>
    /// <param name="timeCreatedUtc">Zeitpunkt für die Altersgrenze (konservativ: jetzt).</param>
    public void MarkReplayed(long afterRecordId, long upToRecordId, IReadOnlySet<long> inScopeFileRecords,
        IReadOnlySet<long> outOfScopeFileRecords, DateTime timeCreatedUtc)
    {
        ArgumentNullException.ThrowIfNull(inScopeFileRecords);
        ArgumentNullException.ThrowIfNull(outOfScopeFileRecords);
        if (upToRecordId <= afterRecordId)
            return;
        var ts = Utc(timeCreatedUtc);
        lock (_lock)
        {
            foreach (var id in outOfScopeFileRecords.Where(id => id > afterRecordId && id <= upToRecordId).Order())
                AddLocked(new ScrubJournalEntry(id, ts, ScrubRecordClass.Noise, null));
            EnqueueGapLocked(new GapFill(afterRecordId + 1, upToRecordId, ts, inScopeFileRecords, outOfScopeFileRecords));
            if (_sessionFirst is { } first)
            {
                if (first > upToRecordId + 1)
                    EnqueueGapLocked(new GapFill(upToRecordId + 1, first - 1, ts, inScopeFileRecords, outOfScopeFileRecords));
            }
            else
            {
                _last = _last is { } last ? Math.Max(last, upToRecordId) : upToRecordId;
            }
        }
    }

    /// <summary>
    /// Prüft die offenen Lücken (darf das Security-Log lesen) und schreibt den Puffer; bei einem Schreibfehler bleiben die
    /// Einträge erhalten und die Ausnahme wird weitergereicht.
    /// </summary>
    /// <returns>Anzahl geschriebener Einträge.</returns>
    public async Task<int> FlushAsync(CancellationToken ct)
    {
        await _flushGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await ResolveGapsAsync(ct).ConfigureAwait(false);
            List<ScrubJournalEntry> batch;
            lock (_lock)
            {
                batch = _buffer;
                _buffer = [];
            }
            if (batch.Count == 0)
                return 0;
            try
            {
                await _writer.AppendAsync(batch, ct).ConfigureAwait(false);
            }
            catch
            {
                lock (_lock)
                {
                    batch.AddRange(_buffer);
                    _buffer = batch;
                }
                throw;
            }
            return batch.Count;
        }
        finally
        {
            _flushGate.Release();
        }
    }

    /// <summary>Gibt das Schreib-Gate frei.</summary>
    public void Dispose() => _flushGate.Dispose();

    private void Add(CorrelatedEvent e, ScrubRecordClass cls, string? eventKey)
    {
        if (e.SourceRecords is not { Count: > 0 } records)
            return;
        lock (_lock)
        {
            foreach (var r in records)
                AddLocked(new ScrubJournalEntry(r.RecordId, Utc(r.TimeCreatedUtc), cls, eventKey));
        }
    }

    private void EnqueueGapLocked(GapFill gap)
    {
        if (gap.To < gap.From)
            return;
        if (gap.To - gap.From + 1 > _options.MaxGapFill || _gaps.Count >= _options.MaxPendingGaps || _counter is null)
        {
            Interlocked.Increment(ref _skippedGaps);
            return;
        }
        _gaps.Add(gap);
    }

    private async Task ResolveGapsAsync(CancellationToken ct)
    {
        List<GapFill> gaps;
        lock (_lock)
        {
            gaps = _gaps;
            _gaps = [];
        }
        for (var i = 0; i < gaps.Count; i++)
        {
            var gap = gaps[i];
            long? count;
            try
            {
                count = await Task.Run(() => _counter!.CountFileSystemRecords(gap.From, gap.To, ct), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Ungeprüfte Lücken bleiben für den nächsten Lauf vorgemerkt
                lock (_lock)
                    _gaps.InsertRange(0, gaps.Skip(i));
                throw;
            }
            catch (Exception)
            {
                count = null; // nicht prüfbar: Lücke bleibt offen
            }

            // Bestätigt nur, wenn der Bereich keine Dateiereignisse außer den gelesenen enthält
            var read = gap.InScope.Count(id => id >= gap.From && id <= gap.To)
                       + gap.OutOfScope.Count(id => id >= gap.From && id <= gap.To);
            if (count != read)
            {
                Interlocked.Increment(ref _skippedGaps);
                continue;
            }
            lock (_lock)
            {
                for (var id = gap.From; id <= gap.To; id++)
                {
                    if (!gap.InScope.Contains(id) && !gap.OutOfScope.Contains(id))
                        AddLocked(new ScrubJournalEntry(id, gap.TimeCreatedUtc, ScrubRecordClass.Noise, null));
                }
            }
        }
    }

    private void AddLocked(ScrubJournalEntry entry)
    {
        if (_buffer.Count >= _options.MaxBuffered)
        {
            Interlocked.Increment(ref _dropped);
            return;
        }
        _buffer.Add(entry);
    }

    private static readonly IReadOnlySet<long> Empty = new HashSet<long>();

    /// <summary>Vorgemerkte Lücke mit den beim Nachspielen gelesenen Dateiereignissen.</summary>
    private sealed record GapFill(long From, long To, DateTime TimeCreatedUtc, IReadOnlySet<long> InScope, IReadOnlySet<long> OutOfScope);

    private static DateTime Utc(DateTime value) => value.Kind switch
    {
        DateTimeKind.Utc => value,
        DateTimeKind.Local => value.ToUniversalTime(),
        _ => DateTime.SpecifyKind(value, DateTimeKind.Utc),
    };
}

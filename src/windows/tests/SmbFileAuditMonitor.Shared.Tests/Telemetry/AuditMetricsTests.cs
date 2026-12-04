using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Telemetry;

namespace SmbFileAuditMonitor.Shared.Tests.Telemetry;

/// <summary>Metriken aus Spec Component 8.2 und Trace-Spans (8.3) über Dekoratoren der Pipeline-Bausteine (Issue #30).</summary>
public sealed class AuditMetricsTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 3, 1, 10, 0, 0, DateTimeKind.Utc);
    private readonly AuditMetrics _metrics = new();
    private readonly Recorder _rec;

    public AuditMetricsTests() => _rec = new Recorder(_metrics.Meter);

    public void Dispose()
    {
        _rec.Dispose();
        _metrics.Dispose();
    }

    [Fact]
    public void Meter_traegtFestenNamen_undAlleSpecInstrumente()
    {
        Assert.Equal("SmbFileAuditMonitor", AuditMetrics.MeterName);
        Assert.Equal(AuditMetrics.MeterName, _metrics.Meter.Name);

        foreach (var name in new[]
                 {
                     "smbaudit.events.captured", "smbaudit.fs.raw_events", "smbaudit.fs.logical_events",
                     "smbaudit.correlation.events", "smbaudit.pipeline.channel.depth", "smbaudit.spool.depth",
                     "smbaudit.sql.write.duration", "smbaudit.sql.batch.size", "smbaudit.deadletter.events",
                     "smbaudit.ledger.verifications", "smbaudit.signalr.connections", "smbaudit.scrub.events",
                     "smbaudit.reconciliation.discrepancies",
                 })
        {
            Assert.Contains(name, _rec.Instruments);
        }
    }

    // Spec 8.2 „dead-letter count“: Bestand offener Dead-Letter als Füllstand (Issue #30)
    [Fact]
    public void DeadLetterBestand_wirdAlsFuellstandBeobachtet_undFehltOhneQuelle()
    {
        _rec.Collect();
        Assert.Empty(_rec.Of("smbaudit.deadletter.pending"));

        _metrics.ObserveDeadLetterBacklog(() => 7);
        _rec.Collect();

        Assert.Contains("smbaudit.deadletter.pending", _rec.Instruments);
        Assert.Equal(7, _rec.Of("smbaudit.deadletter.pending").Last().Value);

        var count = _rec.Of("smbaudit.deadletter.pending").Count;
        _metrics.ObserveDeadLetterBacklog(() => -1); // unbekannt
        _rec.Collect();
        Assert.Equal(count, _rec.Of("smbaudit.deadletter.pending").Count);
    }

    [Fact]
    public async Task Writer_misstBatchgroesseUndLatenz_undStartetSpan()
    {
        using var spans = new SpanRecorder();
        var sut = new MeteredAuditEventWriter(new FakeWriter(), _metrics);

        await sut.WriteBatchAsync([Ledger("a"), Ledger("b"), Ledger("c")], CancellationToken.None);

        Assert.Equal(3, _rec.Sum("smbaudit.sql.batch.size"));
        var duration = Assert.Single(_rec.Of("smbaudit.sql.write.duration"));
        Assert.True(duration.Value >= 0);
        Assert.Equal("ok", duration.Tag("outcome"));
        Assert.Contains(spans.Names, n => n == "ledger.insert");
    }

    [Fact]
    public async Task Writer_Fehler_wirdWeitergereicht_undAlsFehlerGemessen()
    {
        var sut = new MeteredAuditEventWriter(new FakeWriter(fail: true), _metrics);

        await Assert.ThrowsAsync<InvalidOperationException>(() => sut.WriteBatchAsync([Ledger("a")], CancellationToken.None));

        Assert.Equal("error", Assert.Single(_rec.Of("smbaudit.sql.write.duration")).Tag("outcome"));
        Assert.Empty(_rec.Of("smbaudit.sql.batch.size"));
    }

    [Fact]
    public async Task DeadLetterSink_zaehltGeschriebeneEintraege()
    {
        var sut = new MeteredDeadLetterSink(new FakeDeadLetters(), _metrics);

        await sut.WriteAsync(Pending(), "Grund", CancellationToken.None);

        var m = Assert.Single(_rec.Of("smbaudit.deadletter.events"));
        Assert.Equal(("written", 1d), (m.Tag("outcome"), m.Value));
    }

    [Fact]
    public void Correlator_zaehltJeAttributionState_undReichtLueckenWeiter()
    {
        var inner = new FakeCorrelator();
        var sut = new MeteredCorrelator(inner, _metrics);
        inner.Next = [Correlated(AttributionState.Matched), Correlated(AttributionState.Matched), Correlated(AttributionState.NoSubject)];

        Assert.Equal(3, sut.Drain().Count);
        inner.Next = [Correlated(AttributionState.Ambiguous)];
        Assert.Single(sut.FlushAll());
        sut.MarkSecurityGap(T0, T0.AddMinutes(1));

        Assert.Equal(2, _rec.Sum("smbaudit.correlation.events", "attribution_state", "Matched"));
        Assert.Equal(1, _rec.Sum("smbaudit.correlation.events", "attribution_state", "NoSubject"));
        Assert.Equal(1, _rec.Sum("smbaudit.correlation.events", "attribution_state", "Ambiguous"));
        Assert.Equal(1, inner.Gaps);
    }

    [Fact]
    public void Korrelator_meldetVerworfeneOrdnerAenderungszeitenAlsZuwachs()
    {
        var inner = new FakeCorrelator();
        var sut = new MeteredCorrelator(inner, _metrics);

        inner.Dropped = 2;
        _ = sut.Drain();
        _ = sut.Drain();
        inner.Dropped = 5;
        _ = sut.FlushAll();

        Assert.Equal(5, _rec.Sum("smbaudit.correlation.directory_timestamp_dropped"));
    }

    [Fact]
    public void Korrelator_meldetVerworfeneUngepaarteLeseereignisseAlsZuwachs()
    {
        // #57: Volumen des Auflistens von Ordnern (SACL ListDirectory) sichtbar machen
        var inner = new FakeCorrelator();
        var sut = new MeteredCorrelator(inner, _metrics);

        inner.DroppedReads = 3;
        _ = sut.Drain();
        inner.DroppedReads = 7;
        _ = sut.FlushAll();

        Assert.Equal(7, _rec.Sum("smbaudit.correlation.unpaired_reads_dropped"));
    }

    [Fact]
    public void Coalescer_zaehltRohUndLogischeEreignisse()
    {
        var inner = new FakeCoalescer();
        var sut = new MeteredCoalescer(inner, _metrics);

        inner.Next = [];
        _ = sut.Push(new RawFsEvent(@"D:\a.txt", FsChangeKind.Changed, T0)).ToList();
        _ = sut.Push(new RawFsEvent(@"D:\a.txt", FsChangeKind.Changed, T0)).ToList();
        inner.Next = [Logical()];
        _ = sut.Flush().ToList();
        _ = sut.FlushAll().ToList();

        Assert.Equal(2, _rec.Sum("smbaudit.fs.raw_events"));
        Assert.Equal(2, _rec.Sum("smbaudit.fs.logical_events"));
    }

    [Fact]
    public void SpoolBeobachter_zaehltJeGespooltemEreignisEinmal_mitAktionUndZustand_undLeitetWeiter()
    {
        // #58: smbaudit.events.captured je an die Pipeline übergebenem (gespooltem) Ereignis
        var inner = new FakeSpoolObserver();
        var sut = new MeteredSpoolObserver(inner, _metrics);

        sut.OnSpooled(Correlated(AttributionState.Matched), Pending());
        sut.OnSpooled(Correlated(AttributionState.NoSubject), Pending());
        sut.OnSpooled(Correlated(AttributionState.Matched) with { Action = FileAction.Delete }, Pending());
        sut.OnOutOfScope(Correlated(AttributionState.Matched));

        Assert.Equal(3, _rec.Sum("smbaudit.events.captured"));
        Assert.Equal(1, _rec.Sum("smbaudit.events.captured", "attribution_state", "NoSubject"));
        Assert.Equal(2, _rec.Sum("smbaudit.events.captured", "action", "Create"));
        Assert.Equal(1, _rec.Sum("smbaudit.events.captured", "action", "Delete"));
        // Nur Aufzählungswerte als Tags – keine Pfade, keine Identitäten
        Assert.All(_rec.Of("smbaudit.events.captured"),
            m => Assert.Equal(["action", "attribution_state"], m.Tags.Select(t => t.Key).Order(StringComparer.Ordinal)));
        Assert.Equal(3, inner.Spooled);
        Assert.Equal(1, inner.OutOfScope);
    }

    [Fact]
    public void SpoolBeobachter_ohneInnerenBeobachter_zaehltTrotzdem()
    {
        var sut = new MeteredSpoolObserver(null, _metrics);

        sut.OnSpooled(Correlated(AttributionState.Ambiguous), Pending());
        sut.OnOutOfScope(Correlated(AttributionState.Matched));

        Assert.Equal(1, _rec.Sum("smbaudit.events.captured", "attribution_state", "Ambiguous"));
    }

    [Fact]
    public async Task Scrub_undAbgleich_undLedger_werdenGezaehlt()
    {
        await new MeteredScrubRecorder(new FakeScrubRecorder(), _metrics)
            .RecordAsync(new ScrubRunRecord(10, 4, ScrubTrigger.Scheduled, 50), CancellationToken.None);
        await new MeteredReconciliationRunRecorder(new FakeReconRecorder(), _metrics).RecordAsync(
            new ReconciliationRunRecord(1, T0, T0, ReconciliationScanType.Scheduled, 100, 7, ReconciliationRunStatus.Completed, null),
            CancellationToken.None);
        var store = new MeteredLedgerVerificationStore(new FakeLedgerStore(), _metrics);
        await store.RecordAsync(new LedgerVerificationResult(true, T0, LedgerTriggers.Scheduled, "x", null, 1), CancellationToken.None);
        await store.RecordAsync(new LedgerVerificationResult(false, T0, LedgerTriggers.Scheduled, "x", "Abweichung", 1), CancellationToken.None);

        Assert.Equal(10, _rec.Sum("smbaudit.scrub.events", "kind", "processed"));
        Assert.Equal(4, _rec.Sum("smbaudit.scrub.events", "kind", "scrubbed"));
        Assert.Equal(7, _rec.Sum("smbaudit.reconciliation.discrepancies"));
        Assert.Equal(1, _rec.Sum("smbaudit.ledger.verifications", "result", "pass"));
        Assert.Equal(1, _rec.Sum("smbaudit.ledger.verifications", "result", "fail"));
    }

    [Fact]
    public void Tiefen_undVerbindungen_werdenBeobachtet()
    {
        _metrics.ObserveDepths(() => 12, () => 345);
        _metrics.SignalRConnected();
        _metrics.SignalRConnected();
        _metrics.SignalRDisconnected();

        _rec.Collect();

        Assert.Equal(12, _rec.Of("smbaudit.pipeline.channel.depth").Last().Value);
        Assert.Equal(345, _rec.Of("smbaudit.spool.depth").Last().Value);
        Assert.Equal(1, _rec.Sum("smbaudit.signalr.connections"));
    }

    [Fact]
    public void OhneBeobachtung_liefernTiefenKeineWerte()
    {
        _rec.Collect();

        Assert.Empty(_rec.Of("smbaudit.spool.depth"));
    }

    private static LedgerAuditEvent Ledger(string key) =>
        new(key, "FS01", 1, 1, @"D:\a.txt", false, null, "Create", 1, T0, "Matched", 1, null, null);

    private static PendingAuditEvent Pending() =>
        new("k", "FS01", 1, 1, @"D:\a.txt", false, null, "Create", "UNKNOWN", T0, "NoSubject", 0, null, null);

    private static CorrelatedEvent Correlated(AttributionState state) =>
        new(@"d:\a.txt", @"D:\a.txt", FileAction.Create, T0, null, null, state, 1, []);

    private static LogicalFsEvent Logical() => new(@"d:\a.txt", @"D:\a.txt", FileAction.Update, T0);

    /// <summary>Erfasst Messwerte genau eines Meters (keine Vermischung mit parallelen Tests).</summary>
    private sealed class Recorder : IDisposable
    {
        private readonly MeterListener _listener = new();
        private readonly ConcurrentQueue<(string Name, double Value, KeyValuePair<string, object?>[] Tags)> _items = new();

        public Recorder(Meter meter)
        {
            _listener.InstrumentPublished = (i, l) =>
            {
                if (!ReferenceEquals(i.Meter, meter))
                    return;
                Instruments.Add(i.Name);
                l.EnableMeasurementEvents(i);
            };
            _listener.SetMeasurementEventCallback<long>((i, v, t, _) => _items.Enqueue((i.Name, v, t.ToArray())));
            _listener.SetMeasurementEventCallback<int>((i, v, t, _) => _items.Enqueue((i.Name, v, t.ToArray())));
            _listener.SetMeasurementEventCallback<double>((i, v, t, _) => _items.Enqueue((i.Name, v, t.ToArray())));
            _listener.Start();
        }

        public ConcurrentBag<string> Instruments { get; } = [];

        public void Collect() => _listener.RecordObservableInstruments();

        public List<Measure> Of(string name) =>
            _items.Where(x => x.Name == name).Select(x => new Measure(x.Value, x.Tags)).ToList();

        public double Sum(string name, string? tag = null, string? value = null) =>
            Of(name).Where(m => tag is null || m.Tag(tag) == value).Sum(m => m.Value);

        public void Dispose() => _listener.Dispose();
    }

    private sealed record Measure(double Value, KeyValuePair<string, object?>[] Tags)
    {
        public string? Tag(string key) => Tags.FirstOrDefault(t => t.Key == key).Value?.ToString();
    }

    private sealed class SpanRecorder : IDisposable
    {
        private readonly ActivityListener _listener;

        public SpanRecorder()
        {
            _listener = new ActivityListener
            {
                ShouldListenTo = s => s.Name == AuditTelemetry.SourceName,
                Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
                ActivityStopped = a => Names.Add(a.OperationName),
            };
            ActivitySource.AddActivityListener(_listener);
        }

        public ConcurrentBag<string> Names { get; } = [];

        public void Dispose() => _listener.Dispose();
    }

    private sealed class FakeSpoolObserver : SmbFileAuditMonitor.Shared.Pipeline.ISpoolObserver
    {
        public int Spooled { get; private set; }

        public int OutOfScope { get; private set; }

        public void OnSpooled(CorrelatedEvent e, PendingAuditEvent spooled) => Spooled++;

        public void OnOutOfScope(CorrelatedEvent e) => OutOfScope++;
    }

    private sealed class FakeWriter(bool fail = false) : IAuditEventWriter
    {
        public Task<int> WriteBatchAsync(IReadOnlyList<LedgerAuditEvent> batch, CancellationToken ct) =>
            fail ? throw new InvalidOperationException("SQL weg") : Task.FromResult(batch.Count);
    }

    private sealed class FakeDeadLetters : IDeadLetterSink
    {
        public Task WriteAsync(PendingAuditEvent e, string reason, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class FakeCorrelator : ICorrelator
    {
        public IReadOnlyList<CorrelatedEvent> Next { get; set; } = [];

        public int Gaps { get; private set; }

        public long Dropped { get; set; }

        public long DroppedDirectoryTimestampUpdates => Dropped;

        public long DroppedReads { get; set; }

        public long DroppedUnpairedReads => DroppedReads;

        public int PendingCount => 0;

        public void AddFsEvent(LogicalFsEvent e)
        {
        }

        public void AddSecurityEvent(SecurityAuditEvent e)
        {
        }

        public IReadOnlyList<CorrelatedEvent> Drain() => Next;

        public IReadOnlyList<CorrelatedEvent> FlushAll() => Next;

        public void MarkSecurityGap(DateTime from, DateTime to) => Gaps++;
    }

    private sealed class FakeCoalescer : IEventCoalescer
    {
        public IReadOnlyList<LogicalFsEvent> Next { get; set; } = [];

        public int PendingCount => 0;

        public IEnumerable<LogicalFsEvent> Push(RawFsEvent e) => Next;

        public IEnumerable<LogicalFsEvent> Flush() => Next;

        public IEnumerable<LogicalFsEvent> FlushAll() => Next;
    }

    private sealed class FakeScrubRecorder : IScrubRecorder
    {
        public Task RecordAsync(ScrubRunRecord record, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class FakeReconRecorder : IReconciliationRunRecorder
    {
        public Task RecordAsync(ReconciliationRunRecord run, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class FakeLedgerStore : ILedgerVerificationStore
    {
        public Task RecordAsync(LedgerVerificationResult result, CancellationToken ct) => Task.CompletedTask;

        public Task<LedgerVerificationResult?> GetLatestAsync(CancellationToken ct) => Task.FromResult<LedgerVerificationResult?>(null);

        public Task<LedgerHistoryPage> GetHistoryAsync(int page, int pageSize, CancellationToken ct) =>
            Task.FromResult(new LedgerHistoryPage([], page, pageSize, 0));
    }
}

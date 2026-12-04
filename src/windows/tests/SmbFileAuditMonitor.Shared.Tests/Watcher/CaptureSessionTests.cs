using System.Diagnostics.Metrics;
using System.Runtime.CompilerServices;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Shares;
using SmbFileAuditMonitor.Shared.Sources;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Telemetry;
using SmbFileAuditMonitor.Shared.Tests.Pipeline;
using SmbFileAuditMonitor.Shared.Tests.Privacy;
using SmbFileAuditMonitor.Shared.Tests.Reconciliation;
using SmbFileAuditMonitor.Shared.Tests.Scrubbing;
using SmbFileAuditMonitor.Shared.Watcher;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>
/// DI-Verdrahtung der Erfassungssitzung mit Fakes (#42): geordnetes Herunterfahren leert Channel und Spool,
/// gespoolte Ereignisse landen im Scrub-Journal, nachgespielte Bereiche werden journalisiert.
/// </summary>
public sealed class CaptureSessionTests : IDisposable
{
    private const string Root = @"D:\Shares\Finance";
    private const string Root2 = @"D:\Shares\Projekte";
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");

    private readonly InMemoryBaselineStore _baselines = new();
    private readonly FakePlatform _platform = new();
    private readonly InMemorySpool _spool = new();
    private readonly RecordingWriter _writer = new();
    private readonly InMemoryPendingIdentityStore _pending = new();
    private readonly InMemoryCoverageStore _coverage = new();
    private readonly JournalWriter _journal = new();
    private readonly CancellationTokenSource _stop = new();

    public void Dispose() => _stop.Dispose();

    private ICaptureSession Create(bool zweiFreigaben = false, int coalesceWindowMs = 50, AuditMetrics? metrics = null,
        int correlationGraceMs = 400)
    {
        var subjects = new SubjectPseudonymizer(new SubjectKeyHasher(new byte[32]), _pending, TimeProvider.System, TimeSpan.FromHours(1));
        var services = new CaptureServices
        {
            Platform = _platform,
            Spool = _spool,
            Drainer = new SpoolDrainer(_spool, new SubjectKeyResolver(_pending, new InMemoryDataSubjectStore()), _writer,
                new RecordingDeadLetters(), _ => false),
            Pseudonymizer = new AuditEventPseudonymizer(subjects, new EventDeduplicator(new byte[32], 100)),
            Baselines = _baselines,
            Coverage = _coverage,
            RunRecorder = new NullRunRecorder(),
            Hasher = new Sha256FileHasher(),
            Journal = new FakeJournal(),
            JournalWriter = _journal,
            LedgerConfirmer = new FakeConfirmer(),
            ScrubRecorder = new FakeRecorder(),
            ScrubAlerts = new FakeAlerts(),
            Clock = TimeProvider.System,
            Pipeline = new CollectionPipelineOptions { TickIntervalMs = 10, DrainIntervalMs = 10, ShutdownDeadlineMs = 5_000 },
            Coalescer = new CoalescerOptions { CoalesceWindowMs = coalesceWindowMs },
            Scrub = new ScrubOptions(),
            CoverageLag = TimeSpan.FromMilliseconds(50),
            Metrics = metrics,
        };
        return new CaptureSessionFactory(services).Create(Context(zweiFreigaben, correlationGraceMs));
    }

    private static CaptureSessionContext Context(bool zweiFreigaben = false, int correlationGraceMs = 400)
    {
        var registry = new FakeWatcherRegistry();
        registry.Rows.Add(new MonitoredShareRow(10, @"\\FS01\Finance", null, "Finance", true, false, true, null, null, false));
        if (zweiFreigaben)
            registry.Rows.Add(new MonitoredShareRow(11, @"\\FS01\Projekte", null, "Projekte", true, false, true, null, null, false));
        var shares = new ShareConfigLoader(registry, new StaticMapShareResolver(
                [KeyValuePair.Create("Finance", Root), KeyValuePair.Create("Projekte", Root2)]))
            .LoadAsync(Guid.NewGuid(), CancellationToken.None).GetAwaiter().GetResult();
        return new CaptureSessionContext(1, "FS01", shares, new CorrelatorOptions(200, correlationGraceMs));
    }

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMs = 5_000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
                Assert.Fail("Bedingung nicht erreicht.");
            await Task.Delay(5);
        }
    }

    [Fact]
    public async Task LiveErstNachStartAllerQuellen()
    {
        await using var session = Create();
        var live = session.WhenLiveAsync(CancellationToken.None);
        Assert.False(live.IsCompleted);

        var run = session.RunAsync(_stop.Token);
        await live.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(["fs:10", "security"], _platform.Started.Order(StringComparer.Ordinal));

        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task ReconciliationSpieltNurBisZumGemeldetenLiveBeginnNach()
    {
        // #64: Das Live-Abonnement liefert alles hinter dem gemeldeten Beginn; Nachspielen endet dort
        _coverage.Put(new ShareCoverage(10, 100, DateTime.UtcNow.AddMinutes(-6), null, null, 0));
        _platform.Backfill.Extent = new SecurityLogExtent(1, 120);
        _platform.LiveBoundaryRecordId = 110;
        await using var session = Create();
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));

        Assert.True(await session.ReconcileAsync(Context().Shares.Monitored.Single(), CancellationToken.None));

        Assert.Equal(110, _platform.Backfill.RequestedUpTo);
        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task LiveBeginnNachDemErstenAbgleich_wirdIgnoriert()
    {
        // Nach ArmCoverage ist der Beginn verbraucht; eine spätere Meldung (Neustart der Quelle) darf nichts verschieben
        _coverage.Put(new ShareCoverage(10, 100, DateTime.UtcNow.AddMinutes(-6), null, null, 0));
        _platform.Backfill.Extent = new SecurityLogExtent(1, 120);
        await using var session = Create();
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        session.ArmCoverage([10]);

        _platform.LastObserver!.OnLiveBoundary(110);
        Assert.True(await session.ReconcileAsync(Context().Shares.Monitored.Single(), CancellationToken.None));

        Assert.Equal(120, _platform.Backfill.RequestedUpTo);
        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task LogGeloeschtNachErstemAbgleich_neueEpocheWirdAbSatz0NachgespieltPlusLeer()
    {
        // Alte Epoche: Watermark 100. Nach dem Löschen beginnen die RecordIds neu (Logende 5)
        _coverage.Put(new ShareCoverage(10, 100, DateTime.UtcNow.AddMinutes(-6), null, null, 0));
        _platform.Backfill.Extent = new SecurityLogExtent(1, 104);
        await using var session = Create();
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(await session.ReconcileAsync(Context().Shares.Monitored.Single(), CancellationToken.None));
        session.ArmCoverage([10]);

        _platform.Backfill.Extent = new SecurityLogExtent(1, 5);
        _platform.LastObserver!.OnLiveBoundary(1);
        Assert.True(await session.ReconcileAsync(Context().Shares.Monitored.Single(), CancellationToken.None));

        Assert.Equal(0, _platform.Backfill.RequestedAfter);
        Assert.Equal(5, _platform.Backfill.RequestedUpTo);
        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task FehlerImBaselineFlush_blockiertDasScrubJournalNicht()
    {
        _baselines.FailOnApply = new InvalidOperationException("kaputt");
        _baselines.Put(1, new BaselineManifest([], [], DateTime.UtcNow));
        await using var session = Create();
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        var now = DateTime.UtcNow;
        _platform.Fs.Push(new RawFsEvent($@"{Root}.txt", FsChangeKind.Changed, now));
        _platform.Security.Push(new SecurityAuditEvent(4663, $@"\\?\{Root}\a.txt", 0x2, Alice, now, 5));
        await WaitUntilAsync(() => _platform.Fs.Pulled == 1 && _platform.Security.Pulled == 1);
        await _stop.CancelAsync();
        await run;

        await Assert.ThrowsAsync<InvalidOperationException>(() => session.FlushJournalAsync(CancellationToken.None));

        Assert.Single(_journal.Entries);
    }

    [Fact]
    public async Task Herunterfahren_LeertChannelUndSpool_UndJournalisiertGespoolteEreignisse()
    {
        await using var session = Create();
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));

        var now = DateTime.UtcNow;
        _platform.Fs.Push(new RawFsEvent($@"{Root}\a.txt", FsChangeKind.Changed, now));
        _platform.Security.Push(new SecurityAuditEvent(4663, $@"\\?\{Root}\a.txt", 0x2, Alice, now, 5));
        await WaitUntilAsync(() => _platform.Fs.Pulled == 1 && _platform.Security.Pulled == 1);

        // Sofort stoppen: Korrelator und Coalescer werden per FlushAll geleert, der Spool in die Ledger-DB geschrieben
        await _stop.CancelAsync();
        var report = await run;
        await session.FlushJournalAsync(CancellationToken.None);

        Assert.True(report.CompletedWithinDeadline);
        Assert.Equal(0, report.ChannelRemaining);
        Assert.Equal(0, report.SpoolRemaining);
        Assert.Equal(0, _spool.Depth);
        var written = Assert.Single(_writer.Written);
        Assert.Equal(nameof(AttributionState.Matched), written.AttributionState);
        var entry = Assert.Single(_journal.Entries);
        Assert.Equal(new ScrubJournalEntry(5, now, ScrubRecordClass.Ledger, written.EventKey), entry);
    }

    [Fact]
    public async Task MitMetriken_ZaehltCoalescerUndKorrelator_UndMeldetFuellstaende()
    {
        // #54: Die Sitzung umhüllt Coalescer und Korrelator mit den Metered-Dekoratoren (Spec Component 8.2)
        using var metrics = new AuditMetrics();
        var gemessen = new System.Collections.Concurrent.ConcurrentDictionary<string, long>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (i, l) =>
        {
            if (ReferenceEquals(i.Meter, metrics.Meter))
                l.EnableMeasurementEvents(i);
        };
        listener.SetMeasurementEventCallback<long>((i, v, _, _) => gemessen.AddOrUpdate(i.Name, v, (_, alt) => alt + v));
        listener.Start();

        await using var session = Create(metrics: metrics);
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));

        var now = DateTime.UtcNow;
        _platform.Fs.Push(new RawFsEvent($@"{Root}\a.txt", FsChangeKind.Changed, now));
        _platform.Security.Push(new SecurityAuditEvent(4663, $@"\\?\{Root}\a.txt", 0x2, Alice, now, 5));
        await WaitUntilAsync(() => _platform.Fs.Pulled == 1 && _platform.Security.Pulled == 1);
        await _stop.CancelAsync();
        await run;
        listener.RecordObservableInstruments();

        Assert.Equal(1, gemessen.GetValueOrDefault("smbaudit.fs.raw_events"));
        Assert.Equal(1, gemessen.GetValueOrDefault("smbaudit.fs.logical_events"));
        Assert.Equal(1, gemessen.GetValueOrDefault("smbaudit.correlation.events"));
        // #58: genau ein erfasstes, gespooltes Ereignis
        Assert.Equal(1, gemessen.GetValueOrDefault("smbaudit.events.captured"));
        Assert.True(gemessen.ContainsKey("smbaudit.pipeline.channel.depth"), "Kanal-Füllstand nicht gemeldet.");
        Assert.True(gemessen.ContainsKey("smbaudit.spool.depth"), "Spool-Füllstand nicht gemeldet.");
    }

    public static TheoryData<string, string, ulong, string[]> Verschiebungen => new()
    {
        // #49: innerhalb einer Freigabe mit gleicher Datei-ID ein Move mit Benutzer aus dem DELETE am Quellobjekt
        { "in Unterordner", $@"{Root}\ordner\a.txt", 1, [nameof(FileAction.Move)] },
        // Gleichnamige neue Datei (andere Datei-ID): die Löschung bleibt erhalten
        { "gelöscht und neu angelegt", $@"{Root}\ordner\a.txt", 2, [nameof(FileAction.Create), nameof(FileAction.Delete)] },
        // Spec 3b.10: zwischen Freigaben bleiben Delete und Create erhalten
        { "in andere Freigabe", $@"{Root2}\a.txt", 1, [nameof(FileAction.Create), nameof(FileAction.Delete)] },
    };

    [Theory]
    [MemberData(nameof(Verschiebungen))]
    public async Task Verschieben_NurMitGleicherDateiIdInnerhalbDerFreigabeEinMove(
        string szenario, string ziel, ulong zielId, string[] erwartet)
    {
        _platform.Identities[$@"{Root}\a.txt"] = 1;
        _platform.Identities[ziel] = zielId;
        // Breites Fenster: Die Paarung darf nicht von der Laufzeit zwischen den beiden Einspeisungen abhängen.
        // Wie im Betrieb (WatcherServiceSettings.Validate) ist die Nachlaufzeit länger als das Coalescing-Fenster:
        // sonst verfiele das DELETE-Ereignis als NoFsEvent, bevor der Coalescer die FSW-Ereignisse freigibt (#64)
        await using var session = Create(zweiFreigaben: true, coalesceWindowMs: 60_000, correlationGraceMs: 120_000);
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));

        var now = DateTime.UtcNow;
        _platform.Security.Push(new SecurityAuditEvent(4663, $@"\\?\{Root}\a.txt", 0x10000, Alice, now, 7));
        // Je Freigabe eine FSW-Quelle; innerhalb einer Quelle bleibt die Reihenfolge erhalten.
        // Die Änderung vorab lässt den Coalescer die Datei-ID am alten Pfad lesen.
        var zielQuelle = ziel.StartsWith(Root2, StringComparison.Ordinal) ? _platform.Fs2 : _platform.Fs;
        _platform.Fs.Push(
            new RawFsEvent($@"{Root}\a.txt", FsChangeKind.Changed, now.AddMilliseconds(-1)),
            new RawFsEvent($@"{Root}\a.txt", FsChangeKind.Deleted, now));
        zielQuelle.Push(new RawFsEvent(ziel, FsChangeKind.Created, now.AddMilliseconds(1)));
        await WaitUntilAsync(() => _platform.Fs.Pulled + _platform.Fs2.Pulled == 3 && _platform.Security.Pulled == 1);

        await _stop.CancelAsync();
        await run;

        Assert.Equal(erwartet, _writer.Written.Select(w => w.Action).Order(StringComparer.Ordinal));
        if (erwartet is [nameof(FileAction.Move)])
        {
            var move = Assert.Single(_writer.Written);
            Assert.Equal(nameof(AttributionState.Matched), move.AttributionState);
            Assert.Equal($@"{Root}\a.txt", move.OldFilePath);
        }
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    [Fact]
    public async Task ReconciliationNachAusfall_JournalisiertNachgespieltenBereich()
    {
        var t = DateTime.UtcNow.AddMinutes(-5);
        _coverage.Put(new ShareCoverage(10, 100, t.AddMinutes(-1), null, null, 0));
        _platform.Backfill.Extent = new SecurityLogExtent(1, 104);
        _platform.Backfill.Add(Parsed(102, $@"\\?\{Root}\b.txt", t), Parsed(103, @"C:\Windows\x.dll", t));
        _platform.Counter.Count = (from, to) => from == 101 && to == 104 ? 2 : 0;

        await using var session = Create();
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));

        var share = Context().Shares.Monitored.Single();
        Assert.True(await session.ReconcileAsync(share, CancellationToken.None));
        session.ArmCoverage([10]);
        await WaitUntilAsync(() => _writer.Written.Count == 1);

        await _stop.CancelAsync();
        await run;
        await session.FlushJournalAsync(CancellationToken.None);

        var byId = _journal.Entries.ToDictionary(e => e.RecordId);
        Assert.Equal([101L, 102L, 103L, 104L], byId.Keys.Order());
        Assert.Equal(ScrubRecordClass.Ledger, byId[102].Class);
        Assert.Equal(_writer.Written[0].EventKey, byId[102].EventKey);
        Assert.All([101L, 103L, 104L], id => Assert.Equal(ScrubRecordClass.Noise, byId[id].Class));
    }

    [Fact]
    public async Task ReconciliationNachAusfall_UngelesenesDateiereignis_NurFremdeSindRauschen()
    {
        var t = DateTime.UtcNow.AddMinutes(-5);
        _coverage.Put(new ShareCoverage(10, 100, t.AddMinutes(-1), null, null, 0));
        _platform.Backfill.Extent = new SecurityLogExtent(1, 104);
        _platform.Backfill.Add(Parsed(103, @"C:\Windows\x.dll", t));
        // 101 ist ein 4663, das der Parser nicht lesen konnte: im Protokoll zwei Dateiereignisse, gelesen nur eines
        _platform.Counter.Count = (_, _) => 2;

        await using var session = Create();
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(await session.ReconcileAsync(Context().Shares.Monitored.Single(), CancellationToken.None));
        session.ArmCoverage([10]);

        await _stop.CancelAsync();
        await run;
        await session.FlushJournalAsync(CancellationToken.None);

        var entry = Assert.Single(_journal.Entries);
        Assert.Equal((103L, ScrubRecordClass.Noise), (entry.RecordId, entry.Class));
    }

    [Fact]
    public async Task UnvollstaendigeReconciliation_JournalisiertKeinenBereich()
    {
        _coverage.Put(new ShareCoverage(10, 100, DateTime.UtcNow.AddMinutes(-1), null, null, 0));
        _platform.Backfill.Extent = new SecurityLogExtent(1, 104);

        await using var session = Create();
        var run = session.RunAsync(_stop.Token);
        await session.WhenLiveAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(await session.ReconcileAsync(Context().Shares.Monitored.Single(), CancellationToken.None));

        // Freigabe nicht als abgedeckt gemeldet (z. B. weitere Freigabe fehlgeschlagen): kein Füllen
        session.ArmCoverage([]);
        await _stop.CancelAsync();
        await run;
        await session.FlushJournalAsync(CancellationToken.None);

        Assert.Empty(_journal.Entries);
    }

    private static FileAccessParsed Parsed(long id, string path, DateTime ts) =>
        new(new SecurityAuditEvent(4663, path, 0x2, Alice, ts, id), id, "0x1", "File", null);

    // ------------------------------------------------------------------ Fakes

    private sealed class FakePlatform : ICapturePlatform
    {
        public FakeFsSource Fs { get; } = new();
        public FakeFsSource Fs2 { get; } = new();
        public FakeSecuritySource Security { get; } = new();
        public FakeBackfillSource Backfill { get; } = new();
        public List<string> Started { get; } = [];
        public FakeRecordCounter Counter { get; } = new();

        public IFileSystemRecordCounter? FileSystemRecordCounter => Counter;

        public IRawFsEventSource CreateFileSystemSource(string rootPath, IFsOverflowObserver overflow, ISourceStartObserver started, string key) =>
            new StartingFs(rootPath == Root2 ? Fs2 : Fs, () => Start(started, CaptureSourceKind.FileSystem, key));

        public ISecurityEventSource CreateSecuritySource(ISecurityEventObserver observer, ISourceStartObserver started, string key) =>
            new StartingSecurity(Security, observer, () => Start(started, CaptureSourceKind.Security, key));

        public ISecurityLogBackfillSource CreateBackfillSource() => Backfill;

        public IRecordRangeProbe? CreateRecordRangeProbe() => null;

        public ILongPathResolver? LongPathResolver => null;

        public IPathExistence PathExistence { get; } = new NeverExists();

        public Dictionary<string, ulong> Identities { get; } = new(StringComparer.OrdinalIgnoreCase);

        public IFileIdentityProvider? FileIdentityProvider => new FakeIdentityProvider(Identities);

        public IDirectoryScanner DirectoryScanner { get; } = new EmptyScanner();

        public IEventLogMaintenance EventLogMaintenance { get; } = new FakeMaintenance();

        private void Start(ISourceStartObserver observer, CaptureSourceKind kind, string key)
        {
            lock (Started)
                Started.Add(key);
            LastObserver = observer;
            if (kind == CaptureSourceKind.Security && LiveBoundaryRecordId is { } boundary)
                observer.OnLiveBoundary(boundary);
            observer.OnStarted(kind, key, resumed: false);
        }

        public long? LiveBoundaryRecordId { get; set; }

        public ISourceStartObserver? LastObserver { get; private set; }
    }

    private sealed class StartingFs(FakeFsSource inner, Action started) : IRawFsEventSource
    {
        public async IAsyncEnumerable<RawFsEvent> ReadAsync([EnumeratorCancellation] CancellationToken ct)
        {
            started();
            await foreach (var e in inner.ReadAsync(ct))
                yield return e;
        }
    }

    private sealed class StartingSecurity(FakeSecuritySource inner, ISecurityEventObserver observer, Action started) : ISecurityEventSource
    {
        public async IAsyncEnumerable<SecurityAuditEvent> ReadAsync([EnumeratorCancellation] CancellationToken ct)
        {
            started();
            await foreach (var e in inner.ReadAsync(ct))
            {
                observer.OnParsed(new FileAccessParsed(e, e.RecordId ?? 0, "0x1", "File", null));
                yield return e;
            }
        }
    }

    private sealed class FakeIdentityProvider(Dictionary<string, ulong> ids) : IFileIdentityProvider
    {
        public bool TryGetIdentity(string path, out FileIdentity identity)
        {
            identity = default;
            if (!ids.TryGetValue(path, out var id))
                return false;
            identity = new FileIdentity(7, id, 1);
            return true;
        }
    }

    private sealed class FakeRecordCounter : IFileSystemRecordCounter
    {
        public Func<long, long, long?> Count { get; set; } = (_, _) => null;

        public long? CountFileSystemRecords(long fromRecordId, long toRecordId, CancellationToken ct) => Count(fromRecordId, toRecordId);
    }

    private sealed class EmptyScanner : IDirectoryScanner
    {
        public DirectoryScanResult Scan(string rootPath, CancellationToken ct) => new([], []);
    }

    private sealed class NullRunRecorder : IReconciliationRunRecorder
    {
        public Task RecordAsync(ReconciliationRunRecord run, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class JournalWriter : IScrubJournalWriter
    {
        private readonly List<ScrubJournalEntry> _entries = [];

        public List<ScrubJournalEntry> Entries
        {
            get
            {
                lock (_entries)
                    return [.. _entries];
            }
        }

        public Task AppendAsync(IReadOnlyCollection<ScrubJournalEntry> entries, CancellationToken ct)
        {
            lock (_entries)
                _entries.AddRange(entries);
            return Task.CompletedTask;
        }
    }
}

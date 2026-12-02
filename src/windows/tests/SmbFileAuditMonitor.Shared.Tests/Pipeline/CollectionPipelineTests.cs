using System.Text.Json;
using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Tests.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Pipeline;

/// <summary>
/// Ende-zu-Ende-Tests des Pipeline-Hosts mit Fakes (Spec 3b.3/3b.4/3b.7/3b.8, 7.2).
/// Die Zeit läuft ausschließlich über <see cref="FakeTimeProvider"/>; reale Wartezeit dient nur
/// dazu, den Hintergrundschleifen zwischen zwei Zeitschritten Rechenzeit zu geben.
/// </summary>
public sealed class CollectionPipelineTests : IDisposable
{
    private const int CoalesceMs = 100;
    private const int WindowMs = 200;
    private const int GraceMs = 500;
    private const string Root = @"D:\Shares\Finance";

    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly FakeFsSource _fs = new();
    private readonly FakeSecuritySource _sec = new();
    private readonly InMemoryPendingIdentityStore _pending = new();
    private readonly InMemoryDataSubjectStore _subjects = new();
    private readonly SubjectKeyHasher _hasher = new(new byte[32]);
    private readonly RecordingWriter _writer = new();
    private readonly RecordingDeadLetters _deadLetters = new();
    private readonly CancellationTokenSource _stop = new();
    private InMemorySpool _spool = new();

    public void Dispose() => _stop.Dispose();

    private static CollectionPipelineOptions DefaultOptions() => new()
    {
        ChannelCapacity = 4,
        TickIntervalMs = 50,
        DrainIntervalMs = 100,
        ShutdownDeadlineMs = 5_000,
    };

    private CollectionPipeline Create(CollectionPipelineOptions? options = null, IRawFsEventSource? extraFs = null,
        ISpoolObserver? spoolObserver = null)
    {
        var normalizer = new PathNormalizer(new Dictionary<string, string>());
        var coalescer = new EventCoalescer(normalizer, new NeverExists(),
            new CoalescerOptions { CoalesceWindowMs = CoalesceMs }, _clock);
        var correlator = new Correlator(normalizer, new ActionDecoder(), new CorrelatorOptions(WindowMs, GraceMs), _clock);
        var subjects = new SubjectPseudonymizer(_hasher, _pending, _clock, TimeSpan.FromHours(1));
        var pseudonymizer = new AuditEventPseudonymizer(subjects, new EventDeduplicator(new byte[32], CoalesceMs));
        var origins = new ShareOriginResolver(normalizer, [KeyValuePair.Create(Root, new EventOrigin("FS01", 1, 10))]);
        var drainer = new SpoolDrainer(_spool, new SubjectKeyResolver(_pending, _subjects), _writer, _deadLetters,
            ex => ex is TimeoutException, batchSize: 3);

        IRawFsEventSource[] fsSources = extraFs is null ? [_fs] : [_fs, extraFs];
        return new CollectionPipeline(fsSources, [_sec], coalescer, correlator, pseudonymizer, origins,
            _spool, drainer, options ?? DefaultOptions(), _clock, spoolObserver: spoolObserver);
    }

    private RawFsEvent Changed(string name) => new($@"{Root}\{name}", FsChangeKind.Changed, Now());

    private SecurityAuditEvent Write(SubjectIdentity who, string name) =>
        new(4663, $@"\\?\{Root}\{name}", 0x2, who, Now());

    private DateTime Now() => _clock.GetUtcNow().UtcDateTime;

    /// <summary>Schiebt die Uhr in kleinen Schritten vor, bis die Bedingung erfüllt ist.</summary>
    private async Task AdvanceUntilAsync(Func<bool> condition, int stepMs = 25, int maxSteps = 2_000)
    {
        for (var i = 0; i < maxSteps; i++)
        {
            if (condition())
                return;
            _clock.Advance(TimeSpan.FromMilliseconds(stepMs));
            await Task.Delay(2);
        }
        Assert.True(condition(), "Bedingung wurde innerhalb der simulierten Zeit nicht erreicht.");
    }

    private async Task AdvanceAsync(int totalMs, int stepMs = 25)
    {
        for (var elapsed = 0; elapsed < totalMs; elapsed += stepMs)
        {
            _clock.Advance(TimeSpan.FromMilliseconds(stepMs));
            await Task.Delay(2);
        }
    }

    private async Task<PipelineShutdownReport> StopAsync(Task<PipelineShutdownReport> run)
    {
        await _stop.CancelAsync();
        await AdvanceUntilAsync(() => run.IsCompleted);
        return await run;
    }

    // ------------------------------------------------------------------ Durchlauf

    [Fact]
    public async Task FswUndSecurity_LandenAlsMatchedImWriter()
    {
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        _fs.Push(Changed("report.xlsx"));
        _sec.Push(Write(Alice, "report.xlsx"));
        await AdvanceUntilAsync(() => _writer.Written.Count == 1);

        var e = Assert.Single(_writer.Written);
        Assert.Equal(nameof(AttributionState.Matched), e.AttributionState);
        Assert.Equal(nameof(FileAction.Update), e.Action);
        Assert.Equal(100, e.SubjectId);
        Assert.Equal(10, e.MonitoredShareId);
        Assert.Equal($@"{Root}\report.xlsx", e.FilePath);
        Assert.Equal(T0, e.Timestamp);

        await StopAsync(run);
    }

    [Theory]
    [InlineData(true, nameof(FileAction.PermissionChange), nameof(AttributionState.Matched))]
    [InlineData(false, nameof(FileAction.Update), nameof(AttributionState.NoSubject))]
    public async Task Rechteaenderungen_werden_nur_mit_WatchPermissionChanges_erfasst(bool watch, string action, string attribution)
    {
        var options = DefaultOptions();
        var sut = Create(new CollectionPipelineOptions
        {
            ChannelCapacity = options.ChannelCapacity,
            TickIntervalMs = options.TickIntervalMs,
            DrainIntervalMs = options.DrainIntervalMs,
            ShutdownDeadlineMs = options.ShutdownDeadlineMs,
            WatchPermissionChanges = watch,
        });
        var run = sut.RunAsync(_stop.Token);

        _fs.Push(Changed("acl.docx"));
        _sec.Push(new SecurityAuditEvent(4670, $@"\\?\{Root}\acl.docx", 0x40000, Alice, Now()));
        await AdvanceUntilAsync(() => _writer.Written.Count == 1);

        var e = Assert.Single(_writer.Written);
        Assert.Equal(action, e.Action);
        Assert.Equal(attribution, e.AttributionState);
        await StopAsync(run);
    }

    [Fact]
    public async Task FswOhneSecurity_NachGrace_NoSubject()
    {
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        _fs.Push(Changed("a.txt"));
        await AdvanceUntilAsync(() => _writer.Written.Count == 1);

        var e = Assert.Single(_writer.Written);
        Assert.Equal(nameof(AttributionState.NoSubject), e.AttributionState);
        Assert.Equal(1, e.SubjectId);

        await StopAsync(run);
    }

    [Fact]
    public async Task EreignisAusserhalbDerFreigaben_WirdGezaehltNichtGeschrieben()
    {
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        _sec.Push(new SecurityAuditEvent(4663, @"C:\Windows\x.dll", 0x2, Alice, Now()));
        await AdvanceUntilAsync(() => sut.GetStatus().OutOfScope == 1);

        Assert.Empty(_writer.Written);
        Assert.Equal(0, _spool.Depth);

        await StopAsync(run);
    }

    [Fact]
    public async Task SpoolBeobachter_ErhaeltGespooltesEreignisMitEventKey_UndAusserhalbDerFreigaben()
    {
        var observer = new RecordingSpoolObserver();
        var sut = Create(spoolObserver: observer);
        var run = sut.RunAsync(_stop.Token);

        _sec.Push(Write(Alice, "a.txt") with { RecordId = 41 });
        _sec.Push(new SecurityAuditEvent(4663, @"C:\Windows\x.dll", 0x2, Alice, Now(), 42));
        await AdvanceUntilAsync(() => observer.Spooled.Count == 1 && observer.OutOfScope.Count == 1);

        var (spooledEvent, spooledKey) = Assert.Single(observer.Spooled);
        Assert.Equal([41L], spooledEvent.SourceRecords!.Select(r => r.RecordId));
        Assert.Equal(Assert.Single(_spool.Snapshot()).EventKey, spooledKey);
        Assert.Equal([42L], Assert.Single(observer.OutOfScope).SourceRecords!.Select(r => r.RecordId));

        await StopAsync(run);
    }

    // ------------------------------------------------------------------ Backpressure

    [Fact]
    public async Task SpoolVoll_ErfassungPausiert_NichtsVerworfen()
    {
        _spool = new InMemorySpool(capacity: 2);
        _writer.Fail = true;
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        _fs.Push(Changed("1.txt"), Changed("2.txt"), Changed("3.txt"));
        await AdvanceUntilAsync(() => sut.GetStatus().IsCapturePaused);

        // Während der Pause staut sich alles im begrenzten Channel, die Quelle wird nicht weiter geleert
        _fs.Push(Enumerable.Range(4, 20).Select(i => Changed($"{i}.txt")).ToArray());
        await AdvanceAsync(1_000);
        var status = sut.GetStatus();
        Assert.True(status.IsCapturePaused);
        Assert.Equal(2, _spool.Depth);
        Assert.InRange(_fs.Pulled, 3, 3 + DefaultOptions().ChannelCapacity + 1);
        Assert.True(status.IsSpoolAboveHighWaterMark);

        _writer.Fail = false;
        await AdvanceUntilAsync(() => _writer.Written.Count == 23);

        Assert.Equal(23, _writer.Written.Select(e => e.EventKey).Distinct().Count());
        Assert.False(sut.GetStatus().IsCapturePaused);
        Assert.Empty(_deadLetters.Items);

        await StopAsync(run);
    }

    [Fact]
    public async Task IdentitaetspufferFehler_PausiertUndHoltNach()
    {
        _pending.Fail = true;
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        _fs.Push(Changed("a.txt"));
        _sec.Push(Write(Alice, "a.txt"));
        await AdvanceUntilAsync(() => sut.GetStatus().IsCapturePaused);
        Assert.Equal(nameof(IOException), sut.GetStatus().LastStallReason);
        Assert.Equal(1, sut.GetStatus().Backlog);

        _pending.Fail = false;
        await AdvanceUntilAsync(() => _writer.Written.Count == 1);
        Assert.False(sut.GetStatus().IsCapturePaused);

        await StopAsync(run);
    }

    [Fact]
    public async Task SqlAusfall_ErfassungLaeuftWeiter_NachRueckkehrKorrektAttribuiert()
    {
        // Ledger und DataSubjects gleichzeitig nicht erreichbar
        _writer.Fail = true;
        _subjects.Fail = true;
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        _fs.Push(Changed("a.txt"), Changed("b.txt"), Changed("c.txt"));
        _sec.Push(Write(Alice, "a.txt"), Write(Bob, "b.txt"));
        await AdvanceUntilAsync(() => _spool.Depth == 3);

        var during = sut.GetStatus();
        Assert.False(during.IsCapturePaused);
        Assert.Equal(0, during.Stalls);
        Assert.Equal(3, during.Spooled);
        Assert.Equal(2, _pending.Count);
        Assert.Empty(_writer.Written);

        _writer.Fail = false;
        _subjects.Fail = false;
        await AdvanceUntilAsync(() => _writer.Written.Count == 3);

        var bySubject = _writer.Written.ToDictionary(e => e.FilePath[(e.FilePath.LastIndexOf('\\') + 1)..], e => e.SubjectId);
        Assert.Equal(_subjects.IdOf(_hasher.ComputeKey(Alice.Sid)), bySubject["a.txt"]);
        Assert.Equal(_subjects.IdOf(_hasher.ComputeKey(Bob.Sid)), bySubject["b.txt"]);
        Assert.Equal(InMemoryDataSubjectStore.UnknownId, bySubject["c.txt"]);
        Assert.Equal(Alice, _subjects.Rows[bySubject["a.txt"]].Identity);
        Assert.Equal(0, _pending.Count);
        Assert.Empty(_deadLetters.Items);

        await StopAsync(run);
    }

    // ------------------------------------------------------------------ Herunterfahren

    [Fact]
    public async Task Shutdown_LeertChannelUndSpoolInnerhalbDerFrist()
    {
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        _fs.Push(Changed("1.txt"), Changed("2.txt"), Changed("3.txt"), Changed("4.txt"), Changed("5.txt"));
        _sec.Push(Write(Alice, "1.txt"));
        await AdvanceUntilAsync(() => _fs.Pulled == 5 && _sec.Pulled == 1);

        var report = await StopAsync(run);

        Assert.True(report.CompletedWithinDeadline);
        Assert.Equal(new PipelineShutdownReport(true, 0, 0, 0, 0), report);
        Assert.Equal(5, _writer.Written.Count);
        Assert.Equal(0, _spool.Depth);
    }

    [Fact]
    public async Task Shutdown_FlushtEngineSofort_OhneSettleWartezeit()
    {
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        // Offenes Coalescer-Fenster, ungepaartes FSW- und ungepaartes Security-Ereignis
        _fs.Push(Changed("offen.txt"), Changed("gepaart.txt"));
        _sec.Push(Write(Alice, "gepaart.txt"), Write(Bob, "nur-security.txt"));
        await AdvanceUntilAsync(() => _fs.Pulled == 2 && _sec.Pulled == 2, stepMs: 1);

        var started = Now();
        var report = await StopAsync(run);

        Assert.Equal(new PipelineShutdownReport(true, 0, 0, 0, 0), report);
        // Ohne Flush müsste mindestens die Grace-Periode verstreichen; mit Flush genügen Takt und Drain-Intervall
        Assert.True(Now() - started < TimeSpan.FromMilliseconds(GraceMs),
            $"Herunterfahren dauerte {(Now() - started).TotalMilliseconds} ms simulierte Zeit.");
        Assert.Equal(
            [nameof(AttributionState.Matched), nameof(AttributionState.NoFsEvent), nameof(AttributionState.NoSubject)],
            _writer.Written.Select(e => e.AttributionState).Order());
    }

    [Fact]
    public async Task Shutdown_FristUeberschritten_BeendetMitBericht_SpoolBleibtErhalten()
    {
        _writer.Fail = true;
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        _fs.Push(Changed("1.txt"), Changed("2.txt"));
        await AdvanceUntilAsync(() => _spool.Depth == 2);

        var started = Now();
        var report = await StopAsync(run);

        Assert.False(report.CompletedWithinDeadline);
        Assert.Equal(2, report.SpoolRemaining);
        Assert.Equal(2, _spool.Depth);
        Assert.InRange(Now() - started, TimeSpan.FromMilliseconds(5_000), TimeSpan.FromMilliseconds(6_000));
    }

    // ------------------------------------------------------------------ DSGVO

    [Fact]
    public async Task NachPseudonymisierung_KeineKlaridentitaet()
    {
        _writer.Fail = true;
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        // Kollision → Ambiguous mit zwei Kandidaten; dazu ein Security-Event ohne FSW-Event
        _fs.Push(Changed("geheim.xlsx"));
        _sec.Push(Write(Alice, "geheim.xlsx"), Write(Bob, "geheim.xlsx"), Write(Bob, "nur-security.txt"));
        await AdvanceUntilAsync(() => _spool.Depth == 2);
        var spooled = JsonSerializer.Serialize(_spool.Snapshot());

        _writer.Fail = false;
        await AdvanceUntilAsync(() => _writer.Written.Count == 2);
        var report = await StopAsync(run);
        var written = JsonSerializer.Serialize(_writer.Written);
        var status = JsonSerializer.Serialize(sut.GetStatus());
        var shutdown = JsonSerializer.Serialize(report);

        Assert.Contains(_writer.Written, e => e.AttributionState == nameof(AttributionState.Ambiguous));
        foreach (var text in new[] { spooled, written, status, shutdown })
        {
            foreach (var identity in new[] { Alice.Sid, Alice.UserName, Bob.Sid, Bob.UserName, "alice", "bob" })
                Assert.DoesNotContain(identity, text, StringComparison.OrdinalIgnoreCase);
        }
    }

    // ------------------------------------------------------------------ Robustheit

    [Fact]
    public async Task QuellenFehler_WirdNeuGestartet_AndereQuellenLaufenWeiter()
    {
        var flaky = new FlakyFsSource(new RawFsEvent($@"{Root}\nachstart.txt", FsChangeKind.Changed, T0));
        var sut = Create(extraFs: flaky);
        var run = sut.RunAsync(_stop.Token);

        _fs.Push(Changed("normal.txt"));
        await AdvanceUntilAsync(() => _writer.Written.Count == 2);

        Assert.Equal(1, sut.GetStatus().SourceFaults);
        await StopAsync(run);
    }

    [Fact]
    public void Optionen_FristNichtPositiv_WirftAusnahme()
    {
        var options = new CollectionPipelineOptions { ShutdownDeadlineMs = 0 };

        Assert.Throws<ArgumentOutOfRangeException>(() => Create(options));
    }

    [Fact]
    public async Task ZweiterStart_WirftAusnahme()
    {
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        await Assert.ThrowsAsync<InvalidOperationException>(() => sut.RunAsync(_stop.Token));
        await StopAsync(run);
    }

    private sealed class RecordingSpoolObserver : ISpoolObserver
    {
        public List<(CorrelatedEvent Event, string EventKey)> Spooled { get; } = [];
        public List<CorrelatedEvent> OutOfScope { get; } = [];

        public void OnSpooled(CorrelatedEvent e, PendingAuditEvent spooled)
        {
            lock (Spooled)
                Spooled.Add((e, spooled.EventKey));
        }

        public void OnOutOfScope(CorrelatedEvent e)
        {
            lock (OutOfScope)
                OutOfScope.Add(e);
        }
    }
}

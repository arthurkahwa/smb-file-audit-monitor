using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Sources;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Tests.Pipeline;
using SmbFileAuditMonitor.Shared.Tests.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Recovery;

/// <summary>Überlauf-Recovery und Lückenrückfall im Pipeline-Host (Spec 3b.7).</summary>
public sealed class RecoveryPipelineTests : IDisposable
{
    private const int WindowMs = 200;
    private const int GraceMs = 5_000;
    private const string Root = @"D:\Shares\Finance";

    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly FakeFsSource _fs = new();
    private readonly FakeSecuritySource _sec = new();
    private readonly FakeDirectoryScanner _scanner = new();
    private readonly RecordingWriter _writer = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly RecoveryCoordinator _recovery;
    private readonly CollectionPipeline _sut;

    public RecoveryPipelineTests()
    {
        var normalizer = new PathNormalizer(new Dictionary<string, string>());
        var coalescer = new EventCoalescer(normalizer, new NeverExists(), new CoalescerOptions { CoalesceWindowMs = 100 }, _clock);
        var correlator = new Correlator(normalizer, new ActionDecoder(), new CorrelatorOptions(WindowMs, GraceMs), _clock);
        var pending = new InMemoryPendingIdentityStore();
        var subjects = new InMemoryDataSubjectStore();
        var pseudonymizer = new AuditEventPseudonymizer(
            new SubjectPseudonymizer(new SubjectKeyHasher(new byte[32]), pending, _clock, TimeSpan.FromHours(1)),
            new EventDeduplicator(new byte[32], 100));
        var origins = new ShareOriginResolver(normalizer, [KeyValuePair.Create(Root, new EventOrigin("FS01", 1, 10))]);
        var spool = new InMemorySpool();
        var drainer = new SpoolDrainer(spool, new SubjectKeyResolver(pending, subjects), _writer,
            new RecordingDeadLetters(), ex => ex is TimeoutException, batchSize: 3);
        _recovery = new RecoveryCoordinator(new SubtreeRescanner(normalizer, _scanner, _clock),
            new RecordIdGapDetector(), _clock, probe: new FakeRecordRangeProbe { Handler = (_, _) => new RecordRangeProbeResult(9, 0) });
        _sut = new CollectionPipeline([_fs], [_sec], coalescer, correlator, pseudonymizer, origins, spool, drainer,
            new CollectionPipelineOptions { ChannelCapacity = 4, TickIntervalMs = 50, DrainIntervalMs = 100, ShutdownDeadlineMs = 5_000 },
            _clock, recovery: _recovery);
    }

    public void Dispose() => _stop.Dispose();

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

    private async Task StopAsync(Task<PipelineShutdownReport> run)
    {
        await _stop.CancelAsync();
        await AdvanceUntilAsync(() => run.IsCompleted);
        await run;
    }

    [Fact]
    public async Task Ueberlauf_stelltVerpassteEreignisseWiederHer_alsRecoveredNoSubject()
    {
        _scanner.Set(Root, ($@"{Root}\alt.txt", T0.AddMinutes(-5)));
        _recovery.Baseline(Root, CancellationToken.None);
        var run = _sut.RunAsync(_stop.Token);

        _scanner.Set(Root, ($@"{Root}\alt.txt", T0.AddMinutes(-5)), ($@"{Root}\verpasst.txt", T0.AddSeconds(-1)));
        _recovery.OnOverflow(new FsOverflowSignal(Root, FsOverflowReason.BufferOverflow, T0));
        await AdvanceUntilAsync(() => _writer.Written.Count == 1, maxSteps: 4_000);

        var e = Assert.Single(_writer.Written);
        Assert.Equal(nameof(FileAction.Create), e.Action);
        Assert.Equal($@"{Root}\verpasst.txt", e.FilePath);
        Assert.Equal(nameof(AttributionState.NoSubject), e.AttributionState);
        var status = _sut.GetStatus();
        Assert.Equal(1, status.OverflowCount);
        Assert.Equal(1, status.RecoveredEventCount);
        Assert.Equal(0, status.SecurityLogGapCount);

        await StopAsync(run);
    }

    [Fact]
    public async Task BestaetigteLuecke_aendertDieZuordnungNicht_ungepaartesEreignisWartetDieGrace()
    {
        var run = _sut.RunAsync(_stop.Token);

        _recovery.OnParsed(new FileAccessParsed(
            new SecurityAuditEvent(4663, @"\\?\D:\Shares\Finance\x.txt", 0x2, Alice, T0), 10, "0x1", "File", null));
        _recovery.OnParsed(new FileAccessParsed(
            new SecurityAuditEvent(4663, @"\\?\D:\Shares\Finance\x.txt", 0x2, Alice, T0.AddSeconds(2)), 20, "0x2", "File", null));
        _fs.Push(new RawFsEvent($@"{Root}\luecke.txt", FsChangeKind.Changed, T0.AddSeconds(1)));

        await AdvanceUntilAsync(() => _sut.GetStatus().Captured == 1);
        await AdvanceUntilAsync(() => _sut.GetStatus().SecurityLogGapCount == 1);
        Assert.Empty(_writer.Written);

        await AdvanceUntilAsync(() => _writer.Written.Count == 1, maxSteps: 4_000);
        Assert.True(_clock.GetUtcNow() - new DateTimeOffset(T0) >= TimeSpan.FromMilliseconds(GraceMs));
        var e = Assert.Single(_writer.Written);
        Assert.Equal(nameof(AttributionState.NoSubject), e.AttributionState);
        Assert.Equal(1, _sut.GetStatus().SuspectedGapCount);

        await StopAsync(run);
    }

    [Fact]
    public void VorDemStart_sindAlleRecoveryZaehlerNull()
    {
        var status = _sut.GetStatus();

        Assert.Equal((0L, 0L, 0L, 0L),
            (status.OverflowCount, status.SecurityLogGapCount, status.RecoveredEventCount, status.RescanFaultCount));
    }
}

using System.Text.Json;
using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Tests.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Pipeline;

/// <summary>
/// Pipeline-Verdrahtung der freigabeübergreifenden Moves (Spec 3b.10) und der optionalen
/// 5145-Client-IP-Anreicherung (Spec 3b.4 Punkt 7). Zeit nur über <see cref="FakeTimeProvider"/>.
/// </summary>
public sealed class MoveAndClientIpPipelineTests : IDisposable
{
    private const string RootA = @"D:\Shares\A";
    private const string RootB = @"D:\Shares\B";
    private const int ShareA = 10;
    private const int ShareB = 20;

    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly FakeFsSource _fs = new();
    private readonly FakeSecuritySource _sec = new();
    private readonly FakeShareAccessSource _share = new();
    private readonly Dictionary<string, long> _sizes = [];
    private readonly InMemoryPendingIdentityStore _pending = new();
    private readonly InMemoryDataSubjectStore _subjects = new();
    private readonly SubjectKeyHasher _hasher = new(new byte[32]);
    private readonly RecordingWriter _writer = new();
    private readonly RecordingDeadLetters _deadLetters = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly InMemorySpool _spool = new();

    public void Dispose() => _stop.Dispose();

    private CollectionPipeline Create(bool fileShareAuditing, bool moveDetection, bool withComponents = true,
        RecoveryCoordinator? recovery = null)
    {
        var normalizer = new PathNormalizer(new Dictionary<string, string>());
        var correlator = new Correlator(normalizer, new ActionDecoder(), new CorrelatorOptions(200, 500), _clock);
        var subjects = new SubjectPseudonymizer(_hasher, _pending, _clock, TimeSpan.FromHours(1));
        var pseudonymizer = new AuditEventPseudonymizer(subjects, new EventDeduplicator(new byte[32], 100));
        var origins = new ShareOriginResolver(normalizer,
        [
            KeyValuePair.Create(RootA, new EventOrigin("FS01", 1, ShareA)),
            KeyValuePair.Create(RootB, new EventOrigin("FS01", 1, ShareB)),
        ]);
        // Wie in der Erfassungssitzung: Move-Paarung im Coalescer nur innerhalb einer Freigabe (#49)
        var coalescer = new EventCoalescer(normalizer, new NeverExists(),
            new CoalescerOptions { CoalesceWindowMs = 100 }, _clock, origins.SameShare);
        var drainer = new SpoolDrainer(_spool, new SubjectKeyResolver(_pending, _subjects), _writer, _deadLetters,
            ex => ex is TimeoutException, batchSize: 3);

        var options = new CollectionPipelineOptions
        {
            ChannelCapacity = 8,
            TickIntervalMs = 50,
            DrainIntervalMs = 100,
            ShutdownDeadlineMs = 5_000,
            EnableFileShareAuditing = fileShareAuditing,
            EnableMoveDetection = moveDetection,
        };
        return new CollectionPipeline([_fs], [_sec], coalescer, correlator, pseudonymizer, origins, _spool, drainer,
            options, _clock,
            [_share],
            withComponents ? new ClientAddressEnricher(normalizer, new ClientAddressEnricherOptions(), _clock) : null,
            withComponents ? new MoveDetector(new DictionaryMetadata(_sizes), new MoveDetectorOptions(), _clock) : null,
            recovery);
    }

    private DateTime Now() => _clock.GetUtcNow().UtcDateTime;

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

    private async Task StopAsync(Task<PipelineShutdownReport> run)
    {
        await _stop.CancelAsync();
        await AdvanceUntilAsync(() => run.IsCompleted);
        await run;
    }

    private ShareAccessParsed Share(string ip, string root, string relative, SubjectIdentity who) =>
        new(ip, 50123, @"\\*\x", @"\??\" + root, relative, 0x2, who, Now(), 1);

    private SecurityAuditEvent Write(string path, uint mask = 0x2) =>
        new(4663, $@"\\?\{path}", mask, Alice, Now());

    // ------------------------------------------------------------------ Zusammenspiel mit #19

    [Fact]
    public async Task ClientIp_und_Recovery_laufen_gemeinsam_durch_dieselbe_Pipeline()
    {
        var scanner = new Recovery.FakeDirectoryScanner();
        var normalizer = new PathNormalizer(new Dictionary<string, string>());
        var recovery = new RecoveryCoordinator(new SubtreeRescanner(normalizer, scanner, _clock),
            new RecordIdGapDetector(), _clock);
        scanner.Set(RootA);
        recovery.Baseline(RootA, CancellationToken.None);
        var sut = Create(fileShareAuditing: true, moveDetection: true, recovery: recovery);
        var run = sut.RunAsync(_stop.Token);

        _share.Push(Share("192.168.2.15", RootA, "report.xlsx", Alice));
        await AdvanceAsync(100);
        _fs.Push(new RawFsEvent($@"{RootA}\report.xlsx", FsChangeKind.Changed, Now()));
        _sec.Push(Write($@"{RootA}\report.xlsx"));
        scanner.Set(RootA, ($@"{RootA}\verpasst.txt", Now()));
        recovery.OnOverflow(new SmbFileAuditMonitor.Shared.Sources.FsOverflowSignal(
            RootA, SmbFileAuditMonitor.Shared.Sources.FsOverflowReason.BufferOverflow, Now()));
        await AdvanceUntilAsync(() => _writer.Written.Count >= 2, maxSteps: 4_000);

        var matched = Assert.Single(_writer.Written, e => e.FilePath.EndsWith("report.xlsx", StringComparison.Ordinal));
        Assert.Equal("192.168.2.15", matched.ClientIpAddress);
        Assert.Equal(nameof(AttributionState.Matched), matched.AttributionState);
        var recovered = Assert.Single(_writer.Written, e => e.FilePath.EndsWith("verpasst.txt", StringComparison.Ordinal));
        Assert.Equal(nameof(FileAction.Create), recovered.Action);
        Assert.Equal(1, sut.GetStatus().RecoveredEventCount);
        await StopAsync(run);
    }

    // ------------------------------------------------------------------ Client-IP

    [Fact]
    public async Task Markierter_Server_schreibt_ClientIp_ohne_neue_Zeile()
    {
        var sut = Create(fileShareAuditing: true, moveDetection: false);
        var run = sut.RunAsync(_stop.Token);

        _share.Push(Share("192.168.2.15", RootA, "report.xlsx", Alice));
        await AdvanceAsync(100);
        _fs.Push(new RawFsEvent($@"{RootA}\report.xlsx", FsChangeKind.Changed, Now()));
        _sec.Push(Write($@"{RootA}\report.xlsx"));
        await AdvanceUntilAsync(() => _writer.Written.Count >= 1);
        await AdvanceAsync(1_000);

        var e = Assert.Single(_writer.Written);
        Assert.Equal("192.168.2.15", e.ClientIpAddress);
        Assert.Equal(nameof(AttributionState.Matched), e.AttributionState);
        await StopAsync(run);
    }

    [Fact]
    public async Task Ohne_passende_5145_bleibt_ClientIp_null_und_Ereignis_wird_emittiert()
    {
        var sut = Create(fileShareAuditing: true, moveDetection: false);
        var run = sut.RunAsync(_stop.Token);

        _share.Push(Share("192.168.2.15", RootA, "other.xlsx", Alice));
        _fs.Push(new RawFsEvent($@"{RootA}\report.xlsx", FsChangeKind.Changed, Now()));
        _sec.Push(Write($@"{RootA}\report.xlsx"));
        await AdvanceUntilAsync(() => _writer.Written.Count >= 1);

        var e = Assert.Single(_writer.Written);
        Assert.Null(e.ClientIpAddress);
        await StopAsync(run);
    }

    [Fact]
    public async Task Nicht_markierter_Server_fragt_5145_gar_nicht_ab()
    {
        var sut = Create(fileShareAuditing: false, moveDetection: false);
        var run = sut.RunAsync(_stop.Token);

        _share.Push(Share("192.168.2.15", RootA, "report.xlsx", Alice));
        _fs.Push(new RawFsEvent($@"{RootA}\report.xlsx", FsChangeKind.Changed, Now()));
        _sec.Push(Write($@"{RootA}\report.xlsx"));
        await AdvanceUntilAsync(() => _writer.Written.Count >= 1);

        Assert.Equal(0, _share.Pulled);
        Assert.Null(Assert.Single(_writer.Written).ClientIpAddress);
        await StopAsync(run);
    }

    [Fact]
    public async Task ClientIp_steht_nicht_im_Dead_Letter_Fremdfeld_und_Event_bleibt_identitaetsfrei()
    {
        var sut = Create(fileShareAuditing: true, moveDetection: false);
        var run = sut.RunAsync(_stop.Token);

        _share.Push(Share("192.168.2.15", RootA, "report.xlsx", Alice));
        await AdvanceAsync(100);
        _fs.Push(new RawFsEvent($@"{RootA}\report.xlsx", FsChangeKind.Changed, Now()));
        _sec.Push(Write($@"{RootA}\report.xlsx"));
        await AdvanceUntilAsync(() => _writer.Written.Count >= 1);

        var json = JsonSerializer.Serialize(_writer.Written);
        foreach (var identity in new[] { Alice.Sid, Alice.UserName, "alice" })
            Assert.DoesNotContain(identity, json, StringComparison.OrdinalIgnoreCase);
        await StopAsync(run);
    }

    // ------------------------------------------------------------------ Moves

    private async Task PushMoveScenarioAsync()
    {
        // Größe aus früherer Beobachtung auf Freigabe A bekannt (Update), danach Löschung A und Anlage B
        _sizes[$@"{RootA}\plan.pdf".ToLowerInvariant()] = 4096;
        _fs.Push(new RawFsEvent($@"{RootA}\plan.pdf", FsChangeKind.Changed, Now()));
        _sec.Push(Write($@"{RootA}\plan.pdf"));
        await AdvanceAsync(1_000);

        _fs.Push(new RawFsEvent($@"{RootA}\plan.pdf", FsChangeKind.Deleted, Now()));
        _sec.Push(Write($@"{RootA}\plan.pdf", 0x10000));
        _sizes[$@"{RootB}\plan.pdf".ToLowerInvariant()] = 4096;
        _fs.Push(new RawFsEvent($@"{RootB}\plan.pdf", FsChangeKind.Created, Now()));
        _sec.Push(Write($@"{RootB}\plan.pdf"));
    }

    [Fact]
    public async Task Verschiebung_zwischen_Freigaben_erzeugt_zusaetzlich_einen_Move()
    {
        var sut = Create(fileShareAuditing: false, moveDetection: true);
        var run = sut.RunAsync(_stop.Token);

        await PushMoveScenarioAsync();
        await AdvanceUntilAsync(() => _writer.Written.Any(w => w.Action == nameof(FileAction.Move)));
        await AdvanceAsync(500);

        var written = _writer.Written;
        var move = Assert.Single(written, w => w.Action == nameof(FileAction.Move));
        Assert.Equal(ShareB, move.MonitoredShareId);
        Assert.Equal($@"{RootB}\plan.pdf", move.FilePath);
        Assert.Equal($@"{RootA}\plan.pdf", move.OldFilePath);
        // Delete und Create bleiben erhalten
        Assert.Contains(written, w => w.Action == nameof(FileAction.Delete) && w.MonitoredShareId == ShareA);
        Assert.Contains(written, w => w.Action == nameof(FileAction.Create) && w.MonitoredShareId == ShareB);
        await StopAsync(run);
    }

    [Fact]
    public async Task Move_ist_identitaetsfrei()
    {
        var sut = Create(fileShareAuditing: false, moveDetection: true);
        var run = sut.RunAsync(_stop.Token);

        await PushMoveScenarioAsync();
        await AdvanceUntilAsync(() => _writer.Written.Any(w => w.Action == nameof(FileAction.Move)));

        var json = JsonSerializer.Serialize(_writer.Written) + JsonSerializer.Serialize(_deadLetters.Items.Select(i => i.Event));
        foreach (var identity in new[] { Alice.Sid, Alice.UserName, "alice" })
            Assert.DoesNotContain(identity, json, StringComparison.OrdinalIgnoreCase);
        var move = Assert.Single(_writer.Written, w => w.Action == nameof(FileAction.Move));
        Assert.Equal(_subjects.IdOf(_hasher.ComputeKey(Alice.Sid)), move.SubjectId);
        await StopAsync(run);
    }

    [Fact]
    public async Task Ohne_aktivierte_Move_Erkennung_gibt_es_keinen_Move()
    {
        var sut = Create(fileShareAuditing: false, moveDetection: false);
        var run = sut.RunAsync(_stop.Token);

        await PushMoveScenarioAsync();
        await AdvanceAsync(2_000);

        Assert.DoesNotContain(_writer.Written, w => w.Action == nameof(FileAction.Move));
        Assert.True(_writer.Written.Count >= 2);
        await StopAsync(run);
    }

    // ------------------------------------------------------------------ Konfiguration

    [Fact]
    public void Aktivierte_Option_ohne_Baustein_wird_abgelehnt()
    {
        Assert.Throws<ArgumentException>(() => Create(fileShareAuditing: true, moveDetection: false, withComponents: false));
        Assert.Throws<ArgumentException>(() => Create(fileShareAuditing: false, moveDetection: true, withComponents: false));
    }

    private sealed class FakeShareAccessSource : FakeSource<ShareAccessParsed>, IShareAccessEventSource;

    private sealed class DictionaryMetadata(Dictionary<string, long> sizes) : IFileMetadataProvider
    {
        public bool TryGetSize(string canonicalPath, out long size) => sizes.TryGetValue(canonicalPath, out size);
    }
}

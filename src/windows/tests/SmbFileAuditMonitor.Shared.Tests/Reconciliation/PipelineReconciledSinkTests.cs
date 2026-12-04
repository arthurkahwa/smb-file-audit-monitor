using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Tests.Pipeline;
using SmbFileAuditMonitor.Shared.Tests.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Reconciliation;

/// <summary>Die Pipeline nimmt rekonstruierte Ereignisse über den Spool entgegen (Spec 3b.6): begrenzt und identitätsfrei.</summary>
public sealed class PipelineReconciledSinkTests : IDisposable
{
    private const string Root = @"D:\Shares\Finance";
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly InMemoryPendingIdentityStore _pending = new();
    private readonly InMemoryDataSubjectStore _subjects = new();
    private readonly RecordingWriter _writer = new();
    private readonly InMemorySpool _spool = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly FakeSecuritySource _security = new();

    public void Dispose() => _stop.Dispose();

    private CollectionPipeline Create(int capacity = 4)
    {
        var normalizer = new PathNormalizer(new Dictionary<string, string>());
        var coalescer = new EventCoalescer(normalizer, new NeverExists(), new CoalescerOptions { CoalesceWindowMs = 100 }, _clock);
        var correlator = new Correlator(normalizer, new ActionDecoder(), new CorrelatorOptions(200, 500), _clock);
        var subjects = new SubjectPseudonymizer(new SubjectKeyHasher(new byte[32]), _pending, _clock, TimeSpan.FromHours(1));
        var pseudonymizer = new AuditEventPseudonymizer(subjects, new EventDeduplicator(new byte[32], 100));
        var origins = new ShareOriginResolver(normalizer, [KeyValuePair.Create(Root, new EventOrigin("FS01", 1, 10))]);
        var drainer = new SpoolDrainer(_spool, new SubjectKeyResolver(_pending, _subjects), _writer, new RecordingDeadLetters(),
            ex => ex is TimeoutException, batchSize: 3);
        return new CollectionPipeline([new FakeFsSource()], [_security], coalescer, correlator, pseudonymizer,
            origins, _spool, drainer,
            new CollectionPipelineOptions { ChannelCapacity = capacity, TickIntervalMs = 50, DrainIntervalMs = 100, ShutdownDeadlineMs = 5_000 },
            _clock);
    }

    private static CorrelatedEvent Reconciled(string name, SubjectIdentity? who = null) =>
        new($@"{Root}\{name}".ToLowerInvariant(), $@"{Root}\{name}", FileAction.Update, T0.AddMinutes(-5), null, who,
            AttributionState.Reconciled, 0.5, [], Recovered: true);

    private async Task AdvanceUntilAsync(Func<bool> condition)
    {
        for (var i = 0; i < 2_000 && !condition(); i++)
        {
            _clock.Advance(TimeSpan.FromMilliseconds(25));
            await Task.Delay(2);
        }
        Assert.True(condition());
    }

    [Fact]
    public async Task RekonstruiertesEreignis_landetAlsReconciledImLedger_mitPseudonym()
    {
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        await ((IReconciledEventSink)sut).WriteAsync(Reconciled("a.txt", Alice), CancellationToken.None);
        await AdvanceUntilAsync(() => _writer.Written.Count == 1);

        var e = Assert.Single(_writer.Written);
        Assert.Equal(nameof(AttributionState.Reconciled), e.AttributionState);
        Assert.Equal(10, e.MonitoredShareId);
        Assert.Equal($@"{Root}\a.txt", e.FilePath);
        Assert.Equal(T0.AddMinutes(-5), e.Timestamp);

        await _stop.CancelAsync();
        await AdvanceUntilAsync(() => run.IsCompleted);
    }

    [Fact]
    public async Task Abbruch_waehrendDerBegrenzungswartezeit_wirdWeitergereicht()
    {
        var sut = Create(capacity: 1);
        var sink = (IReconciledEventSink)sut;

        // Ohne laufende Pipeline wird der Rückstau nicht abgebaut: der zweite Schreibvorgang muss warten
        await sink.WriteAsync(Reconciled("a.txt"), CancellationToken.None);
        using var cts = new CancellationTokenSource();
        var second = sink.WriteAsync(Reconciled("b.txt"), cts.Token).AsTask();
        await cts.CancelAsync();
        _clock.Advance(TimeSpan.FromSeconds(1));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second);
    }

    // #64: Eine Änderung kurz vor dem Dienststart wird ohne Zuordnung an die Live-Korrelation übergeben; die
    // verzögert geschriebenen Security-Einträge paaren sich dort mit ihr (eine Zeile, mit Benutzer).

    private static LogicalFsEvent Deferred(string name) =>
        new($@"{Root}\{name}".ToLowerInvariant(), $@"{Root}\{name}", FileAction.Create, T0, Recovered: true);

    [Fact]
    public async Task UebergebenesFsEreignis_paartSichMitSpaetEintreffendemSecurityEintrag_zuEinerZeileMitBenutzer()
    {
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        await ((IReconciledEventSink)sut).DeferAsync(Deferred("neu.txt"), CancellationToken.None);
        _security.Push(new SecurityAuditEvent(4663, $@"\\?\{Root}\neu.txt", 0x2, Alice, T0.AddMilliseconds(10)));
        await AdvanceUntilAsync(() => _writer.Written.Count == 1);

        var e = Assert.Single(_writer.Written);
        Assert.Equal(nameof(AttributionState.Matched), e.AttributionState);
        Assert.Equal(nameof(FileAction.Create), e.Action);

        await _stop.CancelAsync();
        await AdvanceUntilAsync(() => run.IsCompleted);
    }

    [Fact]
    public async Task UebergebenesFsEreignis_ohneSecurityEintrag_wirdNachGraceAlsNoSubjectGespeichert()
    {
        var sut = Create();
        var run = sut.RunAsync(_stop.Token);

        await ((IReconciledEventSink)sut).DeferAsync(Deferred("neu.txt"), CancellationToken.None);
        await AdvanceUntilAsync(() => _writer.Written.Count == 1);

        Assert.Equal(nameof(AttributionState.NoSubject), Assert.Single(_writer.Written).AttributionState);

        await _stop.CancelAsync();
        await AdvanceUntilAsync(() => run.IsCompleted);
    }
}

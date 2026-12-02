using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.Shared.Tests.Recovery;

/// <summary>Überlauf- und Lückensignale (Metriken WatcherOverflow, SecurityLogGap; Spec 3b.7, 7, 8).</summary>
public class RecoveryCoordinatorTests
{
    private const string Root = @"D:\Shares\Finance";
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly FakeDirectoryScanner _scanner = new();
    private readonly FakeRecordRangeProbe _probe = new();
    private readonly RecoveryCoordinator _sut;

    public RecoveryCoordinatorTests()
    {
        var rescanner = new SubtreeRescanner(new PathNormalizer(new Dictionary<string, string>()), _scanner, _clock);
        _sut = new RecoveryCoordinator(rescanner, new RecordIdGapDetector(), _clock, probe: _probe);
    }

    private static FileAccessParsed Access(long recordId, DateTime ts) =>
        new(new SecurityAuditEvent(4663, @"\\?\D:\Shares\Finance\a.txt", 0x2, Alice, ts), recordId, "0x1", "File", null);

    [Fact]
    public void Ueberlauf_zaehlt_undVeranlasstRescanDerWurzel()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)), ($@"{Root}\neu.txt", T0.AddSeconds(-1)));

        _sut.OnOverflow(new FsOverflowSignal(Root, FsOverflowReason.BufferOverflow, T0));

        Assert.Equal(1, _sut.OverflowCount);
        Assert.True(_sut.HasPendingRescans);
        var e = Assert.Single(_sut.ProcessPendingRescans(CancellationToken.None));
        Assert.Equal(FileAction.Create, e.Action);
        Assert.False(_sut.HasPendingRescans);
        Assert.Equal(1, _sut.RecoveredEventCount);
    }

    [Fact]
    public void MehrereUeberlaufsignaleDerselbenWurzel_ergebenEinenRescan_zaehlenAberJedes()
    {
        _scanner.Set(Root, ($@"{Root}\x.txt", T0.AddSeconds(-1)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root, ($@"{Root}\x.txt", T0.AddSeconds(-1)), ($@"{Root}\y.txt", T0));

        _sut.OnOverflow(new FsOverflowSignal(Root, FsOverflowReason.BufferOverflow, T0));
        _sut.OnOverflow(new FsOverflowSignal(Root, FsOverflowReason.QueueFull, T0));

        Assert.Equal(2, _sut.OverflowCount);
        Assert.Single(_sut.ProcessPendingRescans(CancellationToken.None));
    }

    [Fact]
    public void FehlendeWurzel_istRescanFehler_ohneDeletes_undWirdWiederholt()
    {
        _scanner.Set(Root, ($@"{Root}\a.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Missing.Add(Root);
        _sut.OnOverflow(new FsOverflowSignal(Root, FsOverflowReason.BufferOverflow, T0));

        Assert.Empty(_sut.ProcessPendingRescans(CancellationToken.None));

        Assert.Equal(1, _sut.RescanFaultCount);
        Assert.True(_sut.HasPendingRescans);
        Assert.Equal(0, _sut.RecoveredEventCount);
    }

    [Fact]
    public void UebersprungeneVerzeichnisse_werdenGezaehlt()
    {
        _scanner.Set(Root, ($@"{Root}\locked\x.txt", T0.AddMinutes(-5)));
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Set(Root);
        _scanner.FailDirectory(Root, $@"{Root}\locked");
        _sut.OnOverflow(new FsOverflowSignal(Root, FsOverflowReason.BufferOverflow, T0));

        Assert.Empty(_sut.ProcessPendingRescans(CancellationToken.None));

        Assert.Equal(1, _sut.RescanSkippedCount);
        Assert.Equal(0, _sut.RescanFaultCount);
    }

    [Fact]
    public void Scannerfehler_wirdGezaehlt_undWurzelBleibtZurWiederholungVorgemerkt()
    {
        _sut.Baseline(Root, CancellationToken.None);
        _scanner.Fail = new IOException("x");
        _sut.OnOverflow(new FsOverflowSignal(Root, FsOverflowReason.BufferOverflow, T0));

        Assert.Empty(_sut.ProcessPendingRescans(CancellationToken.None));

        Assert.Equal(1, _sut.RescanFaultCount);
        Assert.True(_sut.HasPendingRescans);
    }

    private void Jump(long from, long to, DateTime fromTs, DateTime toTs)
    {
        _sut.OnParsed(Access(from, fromTs));
        _sut.OnParsed(Access(to, toTs));
    }

    [Fact]
    public void LueckenloseRecordIds_meldenNichts()
    {
        _sut.OnParsed(Access(1, T0));
        _sut.OnParsed(Access(2, T0.AddSeconds(1)));

        Assert.Equal(0, _sut.SuspectedGapCount);
        Assert.False(_sut.HasPendingGapChecks);
    }

    [Fact]
    public void RecordIdSprung_istNurVerdacht_bisDieSondeBestaetigt()
    {
        Jump(10, 20, T0, T0.AddSeconds(5));

        Assert.Equal(1, _sut.SuspectedGapCount);
        Assert.Equal(0, _sut.SecurityLogGapCount);
        Assert.True(_sut.HasPendingGapChecks);
        Assert.Empty(_sut.TakeGaps(DateTime.MaxValue));
    }

    [Fact]
    public void SondeFindetAlleEintraege_gefilterteFremdereignisse_keineLuecke()
    {
        _probe.Handler = (from, to) => new RecordRangeProbeResult(to - from + 1, to - from + 1);
        Jump(10, 20, T0, T0.AddSeconds(5));

        _sut.ProcessPendingGaps(CancellationToken.None);

        Assert.Equal(1, _sut.SuspectedGapCount);
        Assert.Equal(0, _sut.SecurityLogGapCount);
        Assert.Equal((11L, 19L), _probe.Calls.Single());
        Assert.Empty(_sut.TakeGaps(DateTime.MaxValue));
    }

    [Fact]
    public void FehlendeEintraege_werdenBestaetigt_undMitVerlustzahlGemeldet()
    {
        _probe.Handler = (from, to) => new RecordRangeProbeResult(9, 4);
        Jump(10, 20, T0, T0.AddSeconds(5));

        _sut.ProcessPendingGaps(CancellationToken.None);

        Assert.Equal(1, _sut.SecurityLogGapCount);
        var gap = Assert.Single(_sut.TakeGaps(DateTime.MaxValue));
        Assert.Equal((11L, 19L, 5L), (gap.FromRecordId, gap.ToRecordId, gap.LostRecordCount));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SondeNichtMoeglichOderFehlerhaft_giltAlsBestaetigt(bool throws)
    {
        _probe.Handler = (_, _) => throws ? throw new InvalidOperationException() : null;
        Jump(10, 20, T0, T0.AddSeconds(5));

        _sut.ProcessPendingGaps(CancellationToken.None);

        Assert.Equal(1, _sut.SecurityLogGapCount);
    }

    [Fact]
    public void OhneSonde_bleibtEsBeimVerdacht()
    {
        var rescanner = new SubtreeRescanner(new PathNormalizer(new Dictionary<string, string>()), _scanner, _clock);
        var sut = new RecoveryCoordinator(rescanner, new RecordIdGapDetector(), _clock);
        sut.OnParsed(Access(10, T0));
        sut.OnParsed(Access(20, T0.AddSeconds(5)));

        sut.ProcessPendingGaps(CancellationToken.None);

        Assert.Equal(1, sut.SuspectedGapCount);
        Assert.Equal(0, sut.SecurityLogGapCount);
        Assert.Empty(sut.TakeGaps(DateTime.MaxValue));
    }

    [Fact]
    public void BestaetigteLuecke_wirdErstFreigegeben_wennDasSchliessendeEreignisGeliefertWurde()
    {
        _probe.Handler = (_, _) => new RecordRangeProbeResult(9, 0);
        Jump(10, 20, T0, T0.AddSeconds(5));
        _sut.ProcessPendingGaps(CancellationToken.None);

        Assert.Empty(_sut.TakeGaps(T0.AddSeconds(4)));
        var gap = Assert.Single(_sut.TakeGaps(T0.AddSeconds(5)));
        Assert.Equal(T0.AddSeconds(5), gap.ToTimestamp);
        Assert.Empty(_sut.TakeGaps(DateTime.MaxValue));
    }

    [Fact]
    public void Lueckenfenster_istAufDieMaximaldauerBegrenzt()
    {
        _probe.Handler = (_, _) => new RecordRangeProbeResult(9, 0);
        Jump(10, 20, T0, T0.AddMinutes(10));
        _sut.ProcessPendingGaps(CancellationToken.None);

        var gap = Assert.Single(_sut.TakeGaps(DateTime.MaxValue));
        Assert.Equal(T0.AddMinutes(10).AddSeconds(-30), gap.FromTimestamp);
        Assert.Equal(T0.AddMinutes(10), gap.ToTimestamp);
    }

    [Fact]
    public void ShareAccessUndParseFailed_zaehlenFuerDieLueckenerkennung()
    {
        _sut.OnParsed(new ShareAccessParsed("10.0.0.1", 1, @"\\*\x", null, "a", 0x2, Alice, T0, 1));
        _sut.OnParsed(new ParseFailed(4663, 2, "kaputt"));
        _sut.OnParsed(Access(5, T0.AddSeconds(1)));

        Assert.Equal(1, _sut.SuspectedGapCount);
        _sut.ProcessPendingGaps(CancellationToken.None);
        Assert.Equal((3L, 4L), _probe.Calls.Single());
    }

    [Fact]
    public void ParseFailedOhneRecordId_wirdIgnoriert()
    {
        _sut.OnParsed(new ParseFailed(null, null, "kaputt"));

        Assert.Equal(0, _sut.SuspectedGapCount);
    }

    [Fact]
    public void LogReset_zaehltAlsVerdacht_nurWennIdsFehlen()
    {
        _sut.OnParsed(Access(100_000, T0));
        _sut.OnParsed(Access(1, T0.AddSeconds(1)));

        Assert.Equal(0, _sut.SuspectedGapCount);

        _sut.OnParsed(Access(500, T0.AddSeconds(2)));
        Assert.Equal(1, _sut.SuspectedGapCount);
    }
}

/// <summary>Sonden-Fake; Standard: Bereich vollständig vorhanden.</summary>
internal sealed class FakeRecordRangeProbe : IRecordRangeProbe
{
    public List<(long From, long To)> Calls { get; } = [];

    public Func<long, long, RecordRangeProbeResult?> Handler { get; set; } =
        (from, to) => new RecordRangeProbeResult(to - from + 1, to - from + 1);

    public RecordRangeProbeResult? Probe(long fromRecordId, long toRecordId, CancellationToken ct)
    {
        Calls.Add((fromRecordId, toRecordId));
        return Handler(fromRecordId, toRecordId);
    }
}

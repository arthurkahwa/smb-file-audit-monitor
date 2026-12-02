using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.Recovery;

/// <summary>Rückfall auf reine FSW-Zuordnung im Zeitfenster einer Security-Log-Lücke (Spec 3b.7).</summary>
public class CorrelatorGapTests
{
    private const string Path = @"D:\Shares\Finance\Report.xlsx";
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly Correlator _sut;

    public CorrelatorGapTests()
    {
        _sut = new Correlator(new PathNormalizer(new Dictionary<string, string>()), new ActionDecoder(),
            new CorrelatorOptions(2000, 8000), _clock);
    }

    private static LogicalFsEvent Fs(DateTime ts, bool recovered = false) =>
        new(Path.ToLowerInvariant(), Path, FileAction.Update, ts, null, recovered);

    [Fact]
    public void OhneLuecke_wartetUngepaartesFswEreignisBisZurGrace()
    {
        _sut.AddFsEvent(Fs(T0));
        _clock.Advance(TimeSpan.FromSeconds(3));

        Assert.Empty(_sut.Drain());
    }

    [Fact]
    public void ImLueckenfenster_wartetUngepaartesFswEreignisWeiterhinBisZurGrace()
    {
        _sut.AddFsEvent(Fs(T0));
        _sut.MarkSecurityGap(T0.AddSeconds(-1), T0.AddSeconds(1));
        _clock.Advance(TimeSpan.FromSeconds(3));

        Assert.Empty(_sut.Drain());
    }

    [Fact]
    public void NachGrace_wirdUngepaartesEreignisImLueckenfensterAlsLueckeMarkiert_nichtVerworfen()
    {
        _sut.AddFsEvent(Fs(T0));
        _sut.MarkSecurityGap(T0.AddSeconds(-1), T0.AddSeconds(1));
        _clock.Advance(TimeSpan.FromMilliseconds(8000));

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.NoSubject, e.AttributionState);
        Assert.Null(e.Subject);
        Assert.True(e.SecurityGap);
    }

    [Fact]
    public void AusserhalbDesFensters_istDasEreignisNichtMarkiert()
    {
        _sut.AddFsEvent(Fs(T0.AddMinutes(10)));
        _sut.MarkSecurityGap(T0.AddSeconds(-1), T0.AddSeconds(1));
        _clock.Advance(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(9));

        var e = Assert.Single(_sut.Drain());
        Assert.False(e.SecurityGap);
    }

    [Fact]
    public void AbgelaufenesFenster_markiertNichtMehr()
    {
        _sut.MarkSecurityGap(T0.AddSeconds(-1), T0.AddSeconds(1));
        _clock.Advance(TimeSpan.FromSeconds(20));
        _sut.Drain();
        _sut.AddFsEvent(Fs(T0));
        _clock.Advance(TimeSpan.FromSeconds(9));

        var e = Assert.Single(_sut.Drain());
        Assert.False(e.SecurityGap);
    }

    [Fact]
    public void AnzahlGespeicherterFenster_istBegrenzt_aeltestesFaelltWeg()
    {
        _sut.MarkSecurityGap(T0.AddSeconds(-1), T0.AddSeconds(1));
        for (var i = 1; i <= 300; i++)
            _sut.MarkSecurityGap(T0.AddHours(1).AddSeconds(i), T0.AddHours(1).AddSeconds(i + 1));
        _sut.AddFsEvent(Fs(T0));
        _clock.Advance(TimeSpan.FromSeconds(9));

        var e = Assert.Single(_sut.Drain());
        Assert.False(e.SecurityGap);
    }

    [Fact]
    public void VorhandenesSecurityEreignis_wirdImLueckenfensterWeiterhinGepaart()
    {
        _sut.AddFsEvent(Fs(T0));
        _sut.AddSecurityEvent(new SecurityAuditEvent(4663, @"\\?\" + Path, 0x2, Alice, T0));
        _sut.MarkSecurityGap(T0.AddSeconds(-1), T0.AddSeconds(1));
        _clock.Advance(TimeSpan.FromSeconds(3));

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
    }

    [Fact]
    public void RecoveredMarkierung_bleibtImKorreliertenEreignisErhalten()
    {
        _sut.AddFsEvent(Fs(T0, recovered: true));

        var e = Assert.Single(_sut.FlushAll());
        Assert.True(e.Recovered);
    }
}

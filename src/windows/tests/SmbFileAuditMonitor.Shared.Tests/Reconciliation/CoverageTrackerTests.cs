using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Reconciliation;

namespace SmbFileAuditMonitor.Shared.Tests.Reconciliation;

/// <summary>Watermark der kontinuierlichen Überwachung (Spec 3b.6): konservativ, nie vor der Übergabe der Reconciliation.</summary>
public class CoverageTrackerTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly TimeSpan Lag = TimeSpan.FromSeconds(60);

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly CoverageTracker _sut;

    public CoverageTrackerTests() => _sut = new CoverageTracker(_clock, Lag);

    private static FileAccessParsed Access(long recordId) =>
        new(new SecurityAuditEvent(4663, @"\\?\D:\a", 2, new SubjectIdentity("S-1", "x"), T0), recordId, "0x1", "File", null);

    [Fact]
    public void VorArm_wirdNichtsFestgehalten()
    {
        _sut.OnParsed(Access(10));
        _clock.Advance(Lag * 2);

        Assert.Null(_sut.TakeStable());
    }

    [Fact]
    public void ErstNachDerKarenzzeit_wirdDerStandStabil()
    {
        _sut.Arm();
        _sut.OnParsed(Access(10));
        _clock.Advance(Lag - TimeSpan.FromSeconds(1));
        Assert.Null(_sut.TakeStable());

        _clock.Advance(TimeSpan.FromSeconds(1));
        var stable = _sut.TakeStable();

        Assert.Equal(10, stable!.Value.RecordId);
        Assert.Equal(T0, stable.Value.MonitoredOn);
    }

    [Fact]
    public void LiefertDenNeuestenStabilenStand_nichtDenJuengsten()
    {
        _sut.Arm();
        _sut.OnParsed(Access(10));
        _clock.Advance(TimeSpan.FromSeconds(30));
        _sut.OnParsed(Access(20));
        _clock.Advance(TimeSpan.FromSeconds(31));
        _sut.OnParsed(Access(30));

        var stable = _sut.TakeStable();

        Assert.Equal(10, stable!.Value.RecordId);
    }

    [Fact]
    public void BeiDauerlast_wirdTrotzdemStabil_weilNurJedeSekundeEinStandGemerktWird()
    {
        _sut.Arm();
        for (var i = 1; i <= 300; i++)
        {
            _sut.OnParsed(Access(i));
            _clock.Advance(TimeSpan.FromMilliseconds(500));
        }

        var stable = _sut.TakeStable();

        Assert.NotNull(stable);
        Assert.InRange(stable.Value.RecordId, 170, 200);
    }

    [Fact]
    public void RueckwaertigeRecordIds_senkenDenStandNicht()
    {
        _sut.Arm();
        _sut.OnParsed(Access(50));
        _clock.Advance(TimeSpan.FromSeconds(2));
        _sut.OnParsed(Access(40));
        _clock.Advance(Lag);

        Assert.Equal(50, _sut.TakeStable()!.Value.RecordId);
    }

    [Fact]
    public void UngesundePipeline_verwirftMerkpunkte_undSperrtFuerDieKarenzzeit()
    {
        _sut.Arm();
        _sut.OnParsed(Access(10));
        _clock.Advance(TimeSpan.FromSeconds(30));

        _sut.ReportPipelineHealth(healthy: false);
        _sut.ReportPipelineHealth(healthy: true);
        _sut.OnParsed(Access(11));
        _clock.Advance(Lag);

        Assert.Null(_sut.TakeStable());
    }

    [Fact]
    public void NachGesundung_undKarenzzeit_laeuftDieFortschreibungWeiter()
    {
        _sut.Arm();
        _sut.ReportPipelineHealth(healthy: false);
        _clock.Advance(Lag);
        _sut.ReportPipelineHealth(healthy: true);
        _sut.OnParsed(Access(12));
        _clock.Advance(Lag);

        Assert.Equal(12, _sut.TakeStable()!.Value.RecordId);
    }

    [Fact]
    public void ParseFailed_undShareAccess_zaehlenMitRecordId()
    {
        _sut.Arm();
        _sut.OnParsed(new ParseFailed(4663, 77, "kaputt"));
        _clock.Advance(Lag);

        Assert.Equal(77, _sut.TakeStable()!.Value.RecordId);
    }

    [Fact]
    public async Task Flush_schreibtFuerAlleFreigaben_undNurEinmal()
    {
        var store = new InMemoryCoverageStore();
        _sut.Arm();
        _sut.OnParsed(Access(10));
        _clock.Advance(Lag);

        await _sut.FlushAsync([1, 2], store, CancellationToken.None);
        await _sut.FlushAsync([1, 2], store, CancellationToken.None);

        Assert.Equal(10, store.Get(1)!.LastSeenRecordId);
        Assert.Equal(10, store.Get(2)!.LastSeenRecordId);
        Assert.Equal(T0, store.Get(2)!.LastMonitoredOn);
    }
}

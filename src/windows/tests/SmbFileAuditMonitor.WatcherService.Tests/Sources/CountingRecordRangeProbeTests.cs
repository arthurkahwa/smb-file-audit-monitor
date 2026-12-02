using SmbFileAuditMonitor.Shared.Sources;


namespace SmbFileAuditMonitor.WatcherService.Tests.Sources;

/// <summary>Reine Logik der Bereichssonde (Spec 3b.7); der Windows-Zähler wird durch einen Delegaten ersetzt.</summary>
public class CountingRecordRangeProbeTests
{
    [Fact]
    public void Filter_deckt_den_Bereich_inklusive_ab() =>
        Assert.Equal("*[System[(EventRecordID>=11 and EventRecordID<=19)]]", SecurityEventQuery.BuildRecordRange(11, 19));

    [Fact]
    public void Ungueltiger_Bereich_wirft() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => SecurityEventQuery.BuildRecordRange(5, 4));

    [Fact]
    public void Zaehlt_vorhandene_Eintraege_und_meldet_Verlust()
    {
        string? xpath = null;
        var sut = new CountingRecordRangeProbe((x, _) => { xpath = x; return 6; });

        var r = sut.Probe(11, 19, CancellationToken.None);

        Assert.Equal("*[System[(EventRecordID>=11 and EventRecordID<=19)]]", xpath);
        Assert.Equal(9, r!.Expected);
        Assert.Equal(6, r.Present);
        Assert.Equal(3, r.Lost);
    }

    [Fact]
    public void Vollstaendiger_Bereich_hat_keinen_Verlust()
    {
        var sut = new CountingRecordRangeProbe((_, _) => 9);

        Assert.Equal(0, sut.Probe(11, 19, CancellationToken.None)!.Lost);
    }

    [Fact]
    public void Zu_grosser_Bereich_wird_nicht_gelesen()
    {
        var called = false;
        var sut = new CountingRecordRangeProbe((_, _) => { called = true; return 0; }, maxRange: 10);

        Assert.Null(sut.Probe(1, 100, CancellationToken.None));
        Assert.False(called);
    }

    [Fact]
    public void Nicht_lesbares_Protokoll_ergibt_null()
    {
        var sut = new CountingRecordRangeProbe((_, _) => null);

        Assert.Null(sut.Probe(1, 5, CancellationToken.None));
    }
}

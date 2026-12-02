using SmbFileAuditMonitor.Shared.Pipeline;

namespace SmbFileAuditMonitor.Shared.Tests.Recovery;

/// <summary>Lückenerkennung über Security-Log-RecordIds (Spec 3b.7).</summary>
public class RecordIdGapDetectorTests
{
    [Fact]
    public void ErsteId_IstLueckenlos()
    {
        var sut = new RecordIdGapDetector();

        Assert.Equal(RecordIdSequence.InOrder, sut.Observe(500).Kind);
        Assert.Equal(500, sut.LastRecordId);
    }

    [Fact]
    public void LueckenloseFolge_MeldetNichts()
    {
        var sut = new RecordIdGapDetector();
        sut.Observe(10);

        Assert.Equal(RecordIdSequence.InOrder, sut.Observe(11).Kind);
        Assert.Equal(RecordIdSequence.InOrder, sut.Observe(12).Kind);
    }

    [Fact]
    public void Sprung_MeldetFehlendenBereich()
    {
        var sut = new RecordIdGapDetector();
        sut.Observe(10);

        var o = sut.Observe(15);

        Assert.Equal(RecordIdSequence.Gap, o.Kind);
        Assert.Equal(11, o.MissingFrom);
        Assert.Equal(14, o.MissingTo);
        Assert.Equal(15, sut.LastRecordId);
    }

    [Fact]
    public void KleineRueckwaertsbewegung_IstUnordnung_ohneZustandsaenderung()
    {
        var sut = new RecordIdGapDetector();
        sut.Observe(100);
        sut.Observe(102);

        Assert.Equal(RecordIdSequence.OutOfOrder, sut.Observe(101).Kind);
        Assert.Equal(102, sut.LastRecordId);
        Assert.Equal(RecordIdSequence.InOrder, sut.Observe(103).Kind);
    }

    [Fact]
    public void Duplikat_IstUnordnung()
    {
        var sut = new RecordIdGapDetector();
        sut.Observe(7);

        Assert.Equal(RecordIdSequence.OutOfOrder, sut.Observe(7).Kind);
    }

    [Fact]
    public void GrosserRuecksprung_IstLogReset_mitBereichBisZurNeuenId()
    {
        var sut = new RecordIdGapDetector(reorderTolerance: 100);
        sut.Observe(50_000);

        var o = sut.Observe(4);

        Assert.Equal(RecordIdSequence.LogReset, o.Kind);
        Assert.Equal(1, o.MissingFrom);
        Assert.Equal(3, o.MissingTo);
        Assert.Equal(4, sut.LastRecordId);
        Assert.Equal(RecordIdSequence.InOrder, sut.Observe(5).Kind);
    }

    [Fact]
    public void LogReset_aufId1_hatKeinenFehlendenBereich()
    {
        var sut = new RecordIdGapDetector(reorderTolerance: 100);
        sut.Observe(50_000);

        var o = sut.Observe(1);

        Assert.Equal(RecordIdSequence.LogReset, o.Kind);
        Assert.True(o.MissingTo < o.MissingFrom);
    }

    [Fact]
    public void Toleranz_muss_positiv_sein() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new RecordIdGapDetector(0));
}

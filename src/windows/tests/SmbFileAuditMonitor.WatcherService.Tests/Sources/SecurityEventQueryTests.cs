using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.WatcherService.Tests.Sources;

/// <summary>XPath-Filter für das <c>EventLogWatcher</c>-Abonnement auf das Security-Log.</summary>
public class SecurityEventQueryTests
{
    [Fact]
    public void Standardfilter_umfasst_die_Dateisystem_Ereignisse()
    {
        Assert.Equal(
            "*[System[(EventID=4656 or EventID=4660 or EventID=4663 or EventID=4670)]]",
            SecurityEventQuery.Build(includeShareAccess: false));
    }

    [Fact]
    public void Optional_mit_5145()
    {
        Assert.Equal(
            "*[System[(EventID=4656 or EventID=4660 or EventID=4663 or EventID=4670 or EventID=5145)]]",
            SecurityEventQuery.Build(includeShareAccess: true));
    }

    [Fact]
    public void Mit_Protokoll_geloescht_1102()
    {
        Assert.Equal(
            "*[System[(EventID=4656 or EventID=4660 or EventID=4663 or EventID=4670 or EventID=5145 or EventID=1102)]]",
            SecurityEventQuery.Build(includeShareAccess: true, includeLogCleared: true));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public void Abonnementfilter_enthaelt_nie_eine_RecordId_Grenze(bool shareAccess, bool logCleared)
    {
        // #64, gemessen auf util01: Ein Abonnement mit EventRecordID im XPath liefert keine neuen Ereignisse. Die
        // Startgrenze setzt deshalb ein Bookmark, nie der Filter
        Assert.DoesNotContain("EventRecordID", SecurityEventQuery.Build(shareAccess, logCleared), StringComparison.Ordinal);
    }

    [Fact]
    public void Protokollname_ist_Security()
    {
        Assert.Equal("Security", SecurityEventQuery.LogName);
    }

    [Fact]
    public void Nachspielfilter_begrenzt_RecordIds_und_beschraenkt_auf_Dateisystem_Ereignisse()
    {
        Assert.Equal(
            "*[System[(EventID=4656 or EventID=4660 or EventID=4663 or EventID=4670) and EventRecordID>100 and EventRecordID<=250]]",
            SecurityEventQuery.BuildBackfill(100, 250));
    }

    [Theory]
    [InlineData(-1, 5)]
    [InlineData(5, 4)]
    public void Nachspielfilter_lehnt_ungueltige_Bereiche_ab(long after, long upTo) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => SecurityEventQuery.BuildBackfill(after, upTo));

    [Fact]
    public void Dateiereignisfilter_fuer_RecordId_Bereich_schliesst_Grenzen_ein() =>
        Assert.Equal(
            "*[System[(EventID=4656 or EventID=4660 or EventID=4663 or EventID=4670) and EventRecordID>=101 and EventRecordID<=104]]",
            SecurityEventQuery.BuildFileSystemRecordRange(101, 104));

    [Theory]
    [InlineData(-1, 5)]
    [InlineData(5, 4)]
    public void Dateiereignisfilter_lehnt_ungueltige_Bereiche_ab(long from, long to) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => SecurityEventQuery.BuildFileSystemRecordRange(from, to));

    [Fact]
    public void Dateiereigniszaehler_zaehlt_ueber_den_Bereichsfilter_wenn_der_Bereich_vollstaendig_vorhanden_ist()
    {
        var queries = new List<string>();
        var sut = new CountingFileSystemRecordCounter((q, _) =>
        {
            queries.Add(q);
            return q == SecurityEventQuery.BuildRecordRange(101, 104) ? 4 : 2;
        });

        Assert.Equal(2, sut.CountFileSystemRecords(101, 104, CancellationToken.None));
        Assert.Contains(SecurityEventQuery.BuildRecordRange(101, 104), queries);
        Assert.Contains(SecurityEventQuery.BuildFileSystemRecordRange(101, 104), queries);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(3L)]
    [InlineData(null)]
    public void Dateiereigniszaehler_Bereich_nicht_vollstaendig_vorhanden_ist_nicht_pruefbar(long? present)
    {
        // Rollover oder geleertes Protokoll: null vorhandene, null gelesene Einträge dürfen nie als Rauschen gelten
        var sut = new CountingFileSystemRecordCounter((q, _) => q == SecurityEventQuery.BuildRecordRange(101, 104) ? present : 0);

        Assert.Null(sut.CountFileSystemRecords(101, 104, CancellationToken.None));
    }

    [Fact]
    public void Dateiereigniszaehler_zu_grosser_Bereich_ist_nicht_pruefbar()
    {
        var sut = new CountingFileSystemRecordCounter((_, _) => 0, maxRange: 10);

        Assert.Null(sut.CountFileSystemRecords(1, 11, CancellationToken.None));
    }
}

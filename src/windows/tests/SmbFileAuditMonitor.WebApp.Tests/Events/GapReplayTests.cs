using SmbFileAuditMonitor.WebApp.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Events;

/// <summary>Reine Replay-Logik: begrenzte Nachlieferung, sonst Aufforderung zum REST-Neuladen.</summary>
public sealed class GapReplayTests
{
    private static readonly DateTime Visible = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);

    private static FakeLedger Ledger(int count)
    {
        var l = new FakeLedger();
        for (var i = 1; i <= count; i++)
        {
            l.Add(FakeLedger.Row(i));
        }

        return l;
    }

    [Fact]
    public async Task Verpasste_Zeilen_werden_aufsteigend_nachgeliefert()
    {
        var result = await GapReplay.ReplayAsync(7, Ledger(10), Visible, maxReplay: 50, CancellationToken.None);

        Assert.Equal(ReplayStatus.Replayed, result.Status);
        Assert.Equal([8L, 9, 10], result.Events.Select(e => e.Id).ToArray());
        Assert.Equal(10, result.LatestId);
    }

    [Fact]
    public async Task Nichts_verpasst_ergibt_leere_Nachlieferung()
    {
        var result = await GapReplay.ReplayAsync(10, Ledger(10), Visible, maxReplay: 50, CancellationToken.None);

        Assert.Equal(ReplayStatus.Replayed, result.Status);
        Assert.Empty(result.Events);
        Assert.Equal(10, result.LatestId);
    }

    [Fact]
    public async Task Genau_Maximum_wird_noch_nachgeliefert()
    {
        var result = await GapReplay.ReplayAsync(5, Ledger(10), Visible, maxReplay: 5, CancellationToken.None);

        Assert.Equal(ReplayStatus.Replayed, result.Status);
        Assert.Equal(5, result.Events.Count);
    }

    [Fact]
    public async Task Ueber_dem_Maximum_wird_Neuladen_verlangt_ohne_Zeilen()
    {
        var result = await GapReplay.ReplayAsync(4, Ledger(10), Visible, maxReplay: 5, CancellationToken.None);

        Assert.Equal(ReplayStatus.RefetchRequired, result.Status);
        Assert.Empty(result.Events);
        Assert.Equal(10, result.LatestId);
    }

    [Fact]
    public async Task Ohne_bekannte_Position_wird_Neuladen_verlangt()
    {
        var result = await GapReplay.ReplayAsync(0, Ledger(3), Visible, maxReplay: 50, CancellationToken.None);

        Assert.Equal(ReplayStatus.RefetchRequired, result.Status);
    }

    [Fact]
    public async Task Negative_Position_wirft_ArgumentOutOfRange()
    {
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            GapReplay.ReplayAsync(-1, Ledger(3), Visible, maxReplay: 50, CancellationToken.None));
    }
}

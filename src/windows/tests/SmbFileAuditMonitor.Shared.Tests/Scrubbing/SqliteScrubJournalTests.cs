using SmbFileAuditMonitor.Shared.Scrubbing;

namespace SmbFileAuditMonitor.Shared.Tests.Scrubbing;

/// <summary>Eingebettetes Scrub-Journal mit Wasserzeichen (#25, #42).</summary>
public sealed class SqliteScrubJournalTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private readonly string _path = Path.Combine(Path.GetTempPath(), "fw-journal-" + Guid.NewGuid().ToString("N") + ".db");

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        foreach (var file in Directory.GetFiles(Path.GetDirectoryName(_path)!, Path.GetFileName(_path) + "*"))
            File.Delete(file);
    }

    private SqliteScrubJournal Open() => new(new ScrubJournalOptions { Path = _path });

    private static ScrubJournalEntry Ledger(long id, string key) => new(id, T0.AddSeconds(id), ScrubRecordClass.Ledger, key);

    private static ScrubJournalEntry Noise(long id) => new(id, T0.AddSeconds(id), ScrubRecordClass.Noise, null);

    [Fact]
    public async Task Eintraege_AufsteigendGelesen_UndDauerhaft()
    {
        using (var journal = Open())
            await journal.AppendAsync([Ledger(3, "k3"), Noise(1), Ledger(2, "k2")], CancellationToken.None);

        using var reopened = Open();
        var entries = await reopened.ReadAfterAsync(0, 10, CancellationToken.None);

        Assert.Equal([Noise(1), Ledger(2, "k2"), Ledger(3, "k3")], entries);
        Assert.Equal(DateTimeKind.Utc, entries[0].TimeCreatedUtc.Kind);
        Assert.Equal([Ledger(3, "k3")], await reopened.ReadAfterAsync(2, 10, CancellationToken.None));
        Assert.Single(await reopened.ReadAfterAsync(0, 1, CancellationToken.None));
    }

    [Fact]
    public async Task Ledger_UeberschreibtRauschen_NieUmgekehrt()
    {
        using var journal = Open();
        await journal.AppendAsync([Noise(5), Ledger(6, "k6")], CancellationToken.None);
        await journal.AppendAsync([Ledger(5, "k5"), Noise(6), Ledger(6, "anders")], CancellationToken.None);

        Assert.Equal([Ledger(5, "k5"), Ledger(6, "k6")], await journal.ReadAfterAsync(0, 10, CancellationToken.None));
    }

    [Fact]
    public async Task Ledger_OhneEventKey_Wirft()
    {
        using var journal = Open();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            journal.AppendAsync([new ScrubJournalEntry(1, T0, ScrubRecordClass.Ledger, null)], CancellationToken.None));
        Assert.Empty(await journal.ReadAfterAsync(0, 10, CancellationToken.None));
    }

    [Fact]
    public async Task Wasserzeichen_Dauerhaft_SinktNie_UndRaeumtBestaetigteAuf()
    {
        using (var journal = Open())
        {
            Assert.Equal(0, await journal.GetWatermarkAsync(CancellationToken.None));
            await journal.AppendAsync([Noise(1), Noise(2), Noise(3)], CancellationToken.None);
            await journal.AdvanceWatermarkAsync(2, CancellationToken.None);
            await journal.AdvanceWatermarkAsync(1, CancellationToken.None);
        }

        using var reopened = Open();
        Assert.Equal(2, await reopened.GetWatermarkAsync(CancellationToken.None));
        Assert.Equal([Noise(3)], await reopened.ReadAfterAsync(0, 10, CancellationToken.None));
        Assert.Equal(1, reopened.Count);
    }

    [Fact]
    public async Task EintraegeUnterHalbDesWasserzeichens_WerdenNichtMehrAufgenommen()
    {
        using var journal = Open();
        await journal.AppendAsync([Noise(1)], CancellationToken.None);
        await journal.AdvanceWatermarkAsync(1, CancellationToken.None);
        await journal.AppendAsync([Ledger(1, "spaet"), Noise(2)], CancellationToken.None);

        Assert.Equal([Noise(2)], await journal.ReadAfterAsync(0, 10, CancellationToken.None));
    }
}

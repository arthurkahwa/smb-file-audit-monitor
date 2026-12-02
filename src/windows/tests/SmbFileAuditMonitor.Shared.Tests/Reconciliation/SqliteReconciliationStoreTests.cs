using SmbFileAuditMonitor.Shared.Reconciliation;

namespace SmbFileAuditMonitor.Shared.Tests.Reconciliation;

/// <summary>Eingebetteter Speicher für Baseline-Manifest und Coverage-Watermark (Spec 3b.6).</summary>
public sealed class SqliteReconciliationStoreTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private readonly string _path = Path.Combine(Path.GetTempPath(), "fw-recon-" + Guid.NewGuid().ToString("N") + ".db");

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        foreach (var file in Directory.GetFiles(Path.GetDirectoryName(_path)!, Path.GetFileName(_path) + "*"))
            File.Delete(file);
    }

    private SqliteReconciliationStore Open() => new(new ReconciliationStoreOptions { Path = _path });

    private static BaselineEntry Entry(string name, string? hash = null, bool dir = false) =>
        new($@"d:\s\{name}", $@"D:\S\{name}", dir, dir ? 0 : 5, T0.AddMinutes(-1), hash);

    [Fact]
    public async Task Manifest_RundreiseMitUnsicherenVerzeichnissen_undDauerhaft()
    {
        using (var store = Open())
        {
            await store.ReplaceAsync(3, new BaselineManifest([Entry("a.txt", "abc"), Entry("sub", dir: true)], [@"d:\s\gesperrt"], T0), CancellationToken.None);
        }

        using var reopened = Open();
        var manifest = await reopened.LoadAsync(3, 100, CancellationToken.None);

        Assert.NotNull(manifest);
        Assert.Equal(T0, manifest.CapturedOn);
        Assert.Equal(DateTimeKind.Utc, manifest.CapturedOn.Kind);
        Assert.Equal([@"d:\s\gesperrt"], manifest.UncertainDirectories);
        var a = manifest.Entries.Single(e => e.CanonicalPath.EndsWith("a.txt", StringComparison.Ordinal));
        Assert.Equal("abc", a.Sha256);
        Assert.Equal(5, a.Length);
        Assert.Equal(T0.AddMinutes(-1), a.LastWriteUtc);
        Assert.Equal(DateTimeKind.Utc, a.LastWriteUtc.Kind);
        Assert.Equal(@"D:\S\a.txt", a.DisplayPath);
        Assert.True(manifest.Entries.Single(e => e.IsDirectory).IsDirectory);
    }

    [Fact]
    public async Task UnbekannteFreigabe_liefertNull_undFreigabenSindGetrennt()
    {
        using var store = Open();
        await store.ReplaceAsync(1, new BaselineManifest([Entry("a")], [], T0), CancellationToken.None);

        Assert.Null(await store.LoadAsync(2, 100, CancellationToken.None));
        Assert.Single((await store.LoadAsync(1, 100, CancellationToken.None))!.Entries);
    }

    [Fact]
    public async Task Replace_ersetztDenKompletenBestand_atomar()
    {
        using var store = Open();
        await store.ReplaceAsync(1, new BaselineManifest([Entry("a"), Entry("b")], [@"d:\x"], T0), CancellationToken.None);

        await store.ReplaceAsync(1, new BaselineManifest([Entry("c")], [], T0.AddHours(1)), CancellationToken.None);

        var manifest = (await store.LoadAsync(1, 100, CancellationToken.None))!;
        Assert.Equal([@"d:\s\c"], manifest.Entries.Select(e => e.CanonicalPath));
        Assert.Empty(manifest.UncertainDirectories);
        Assert.Equal(T0.AddHours(1), manifest.CapturedOn);
    }

    [Fact]
    public async Task Load_ueberDemLimit_wirftStattStillAbzuschneiden()
    {
        using var store = Open();
        await store.ReplaceAsync(1, new BaselineManifest([Entry("a"), Entry("b"), Entry("c")], [], T0), CancellationToken.None);

        await Assert.ThrowsAsync<InvalidDataException>(() => store.LoadAsync(1, 2, CancellationToken.None));
    }

    [Fact]
    public async Task Coverage_ohneEintrag_liefertNull()
    {
        using var store = Open();

        Assert.Null(await store.GetAsync(1, CancellationToken.None));
    }

    [Fact]
    public async Task AdvanceMonitored_istMonoton_undRueckschritteWerdenIgnoriert()
    {
        using var store = Open();
        await store.AdvanceMonitoredAsync(1, 100, T0, CancellationToken.None);
        await store.AdvanceMonitoredAsync(1, 90, T0.AddMinutes(5), CancellationToken.None);
        await store.AdvanceMonitoredAsync(1, 100, T0.AddMinutes(6), CancellationToken.None);

        var c = (await store.GetAsync(1, CancellationToken.None))!;

        Assert.Equal(100, c.LastSeenRecordId);
        Assert.Equal(T0, c.LastMonitoredOn);

        await store.AdvanceMonitoredAsync(1, 101, T0.AddMinutes(7), CancellationToken.None);
        c = (await store.GetAsync(1, CancellationToken.None))!;
        Assert.Equal(101, c.LastSeenRecordId);
        Assert.Equal(T0.AddMinutes(7), c.LastMonitoredOn);
    }

    [Fact]
    public async Task RecordReconciled_setztWatermarkAbsolut_undBehaeltMonitoredOn()
    {
        using var store = Open();
        await store.AdvanceMonitoredAsync(1, 5000, T0, CancellationToken.None);

        await store.RecordReconciledAsync(1, 20, T0.AddHours(1), T0.AddHours(1), 7, CancellationToken.None);

        var c = (await store.GetAsync(1, CancellationToken.None))!;
        Assert.Equal(20, c.LastSeenRecordId);
        Assert.Equal(T0, c.LastMonitoredOn);
        Assert.Equal(T0.AddHours(1), c.LastReconciledOn);
        Assert.Equal(T0.AddHours(1), c.ReconstructedThroughOn);
        Assert.Equal(7, c.KnownLostRecords);
    }

    [Fact]
    public async Task RecordReconciled_ohneWatermark_laesstDenAltenWertStehen()
    {
        using var store = Open();
        await store.AdvanceMonitoredAsync(1, 50, T0, CancellationToken.None);

        await store.RecordReconciledAsync(1, null, T0.AddHours(1), T0.AddHours(1), 0, CancellationToken.None);

        Assert.Equal(50, (await store.GetAsync(1, CancellationToken.None))!.LastSeenRecordId);
    }

    [Fact]
    public void Optionen_ohnePfad_sindUngueltig() =>
        Assert.Throws<ArgumentException>(() => new SqliteReconciliationStore(new ReconciliationStoreOptions { Path = " " }));
}

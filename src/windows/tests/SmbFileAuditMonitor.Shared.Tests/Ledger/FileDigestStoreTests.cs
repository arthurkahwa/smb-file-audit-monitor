using SmbFileAuditMonitor.Shared.Ledger;

namespace SmbFileAuditMonitor.Shared.Tests.Ledger;

/// <summary>Dateibasierte Digest-Ablage (WORM-Share, Issue #28): nur anhängen, nie überschreiben.</summary>
public sealed class FileDigestStoreTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 3, 1, 12, 0, 0, 123, DateTimeKind.Utc);
    private readonly string _dir = Directory.CreateTempSubdirectory("sfam-worm-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private FileDigestStore Sut() => new(_dir);

    [Fact]
    public async Task Schreiben_legtNeueDateiMitSortierbaremZeitstempelAn()
    {
        var path = await Sut().WriteAsync(T0, """{"block_id":1}""", CancellationToken.None);

        Assert.Equal(_dir, Path.GetDirectoryName(path));
        Assert.Equal("digest-20260301T120000123Z.json", Path.GetFileName(path));
        Assert.Equal("""{"block_id":1}""", await File.ReadAllTextAsync(path));
    }

    [Fact]
    public async Task GleicherZeitstempel_ueberschreibtNie_sondernNimmtSuffix()
    {
        var first = await Sut().WriteAsync(T0, """{"block_id":1}""", CancellationToken.None);
        var second = await Sut().WriteAsync(T0, """{"block_id":2}""", CancellationToken.None);

        Assert.NotEqual(first, second);
        Assert.Equal("""{"block_id":1}""", await File.ReadAllTextAsync(first));
        Assert.Equal("""{"block_id":2}""", await File.ReadAllTextAsync(second));
    }

    [Fact]
    public async Task Lesen_liefertAlleDigestsAelteresZuerst_ignoriertFremdeDateien()
    {
        await Sut().WriteAsync(T0.AddMinutes(30), """{"block_id":2}""", CancellationToken.None);
        await Sut().WriteAsync(T0, """{"block_id":1}""", CancellationToken.None);
        await File.WriteAllTextAsync(Path.Combine(_dir, "notizen.txt"), "kein Digest");

        var all = await Sut().ReadAllAsync(CancellationToken.None);

        Assert.Equal(["""{"block_id":1}""", """{"block_id":2}"""], all);
    }

    [Fact]
    public async Task Lesen_beschaedigteDatei_wirftInvalidData()
    {
        await File.WriteAllTextAsync(Path.Combine(_dir, "digest-20260301T120000000Z.json"), "{kaputt");

        await Assert.ThrowsAsync<InvalidDataException>(() => Sut().ReadAllAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Lesen_keinJsonObjekt_wirftInvalidData()
    {
        await File.WriteAllTextAsync(Path.Combine(_dir, "digest-20260301T120000000Z.json"), "[1,2]");

        await Assert.ThrowsAsync<InvalidDataException>(() => Sut().ReadAllAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Schreiben_keinJsonObjekt_wirdAbgewiesen_nichtsEntstehtDatei()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => Sut().WriteAsync(T0, "kein json", CancellationToken.None));

        Assert.Empty(Directory.GetFiles(_dir));
    }

    [Fact]
    public async Task FehlendesVerzeichnis_wirdNichtStillAngelegt()
    {
        var sut = new FileDigestStore(Path.Combine(_dir, "fehlt"));

        await Assert.ThrowsAsync<DirectoryNotFoundException>(() => sut.WriteAsync(T0, "{}", CancellationToken.None));
        await Assert.ThrowsAsync<DirectoryNotFoundException>(() => sut.ReadAllAsync(CancellationToken.None));
    }

    [Fact]
    public void Ort_istDasVerzeichnis() => Assert.Equal(_dir, Sut().Location);
}

using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Shares;
using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>Freigabekonfiguration aus der DB mit UNC↔lokal-Abbildung und Unresolved-Markierung (Spec 3b.1).</summary>
public class ShareConfigLoaderTests
{
    private static readonly Guid Instance = Guid.Parse("11111111-1111-1111-1111-111111111111");

    private readonly FakeWatcherRegistry _registry = new();
    private readonly ShareConfigLoader _sut;

    public ShareConfigLoaderTests()
    {
        var resolver = new StaticMapShareResolver(new Dictionary<string, string>
        {
            ["Finance"] = @"D:\Shares\Finance",
            ["Hr"] = @"D:\Shares\Hr",
        });
        _sut = new ShareConfigLoader(_registry, resolver);
    }

    private static MonitoredShareRow Row(int id, string unc, string? local = null, bool enabled = true, bool unresolved = false) =>
        new(id, unc, local, "x", enabled, unresolved, true, null, null, false);

    [Fact]
    public async Task AufgeloesteFreigabe_WirdUeberwacht_MitAbbildungUndSchreibtLocalPath()
    {
        _registry.Rows.Add(Row(10, @"\\FS01\Finance"));

        var config = await _sut.LoadAsync(Instance, CancellationToken.None);

        var share = Assert.Single(config.Monitored);
        Assert.Equal(@"D:\Shares\Finance", share.LocalPath);
        Assert.Equal(@"D:\Shares\Finance", config.ShareMap[@"\\FS01\Finance"]);
        Assert.Equal([(Instance, 10, (string?)@"D:\Shares\Finance")], _registry.LocalPathWrites);
    }

    [Fact]
    public async Task NichtAufloesbareFreigabe_WirdAlsUnresolvedMarkiert_UndNichtUeberwacht()
    {
        _registry.Rows.Add(Row(11, @"\\FS01\Unbekannt"));

        var config = await _sut.LoadAsync(Instance, CancellationToken.None);

        Assert.Empty(config.Monitored);
        Assert.Empty(config.ShareMap);
        var share = Assert.Single(config.Shares);
        Assert.True(share.Unresolved);
        Assert.NotNull(share.ResolutionError);
        Assert.Equal([(Instance, 11, (string?)null)], _registry.LocalPathWrites);
    }

    [Fact]
    public async Task BereitsKorrektGespeichert_SchreibtNichts()
    {
        _registry.Rows.Add(Row(10, @"\\FS01\Finance", @"d:\shares\finance"));
        _registry.Rows.Add(Row(11, @"\\FS01\Unbekannt", null, unresolved: true));

        var config = await _sut.LoadAsync(Instance, CancellationToken.None);

        Assert.Empty(_registry.LocalPathWrites);
        Assert.Single(config.Monitored);
    }

    [Fact]
    public async Task FrueherUnresolved_JetztAufloesbar_WirdUeberwachtUndGeschrieben()
    {
        _registry.Rows.Add(Row(12, @"\\FS01\Hr", null, unresolved: true));

        var config = await _sut.LoadAsync(Instance, CancellationToken.None);

        Assert.Single(config.Monitored);
        Assert.Equal([(Instance, 12, (string?)@"D:\Shares\Hr")], _registry.LocalPathWrites);
    }

    [Fact]
    public async Task GeaenderterLokalerPfad_WirdNachgezogen()
    {
        _registry.Rows.Add(Row(10, @"\\FS01\Finance", @"E:\Alt\Finance"));

        await _sut.LoadAsync(Instance, CancellationToken.None);

        Assert.Equal([(Instance, 10, (string?)@"D:\Shares\Finance")], _registry.LocalPathWrites);
    }

    [Fact]
    public async Task DeaktivierteFreigabe_WirdWederAufgeloestNochUeberwacht()
    {
        _registry.Rows.Add(Row(13, @"\\FS01\Finance", null, enabled: false));

        var config = await _sut.LoadAsync(Instance, CancellationToken.None);

        Assert.Empty(config.Monitored);
        Assert.Empty(_registry.LocalPathWrites);
        Assert.Single(config.Shares);
    }

    [Theory]
    [InlineData(@"D:\Shares\Finance")]
    [InlineData(@"\\FS01")]
    public async Task KeinGueltigerUncPfad_IstUnresolved(string unc)
    {
        _registry.Rows.Add(Row(14, unc));

        var config = await _sut.LoadAsync(Instance, CancellationToken.None);

        Assert.Empty(config.Monitored);
        Assert.True(Assert.Single(config.Shares).Unresolved);
    }

    [Fact]
    public async Task Abbildung_SpeistPathNormalizerUndShareOriginResolver()
    {
        _registry.Rows.Add(Row(10, @"\\FS01\Finance"));
        _registry.Rows.Add(Row(11, @"\\FS01\Hr"));
        var config = await _sut.LoadAsync(Instance, CancellationToken.None);

        var normalizer = new PathNormalizer(config.ShareMap);
        var origins = new ShareOriginResolver(normalizer, config.OriginRoots("FS01", 7));

        var canonical = normalizer.Canonical(@"\\FS01\Finance\Q1\a.xlsx");
        Assert.Equal(@"d:\shares\finance\q1\a.xlsx", canonical);
        Assert.True(origins.TryResolve(canonical, out var origin));
        Assert.Equal(new EventOrigin("FS01", 7, 10), origin);
    }
}

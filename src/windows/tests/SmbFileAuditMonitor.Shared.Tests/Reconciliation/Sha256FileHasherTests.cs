using System.Security.Cryptography;
using SmbFileAuditMonitor.Shared.Reconciliation;

namespace SmbFileAuditMonitor.Shared.Tests.Reconciliation;

/// <summary>Hash kleiner Dateien für das Baseline-Manifest (Spec 3b.6): begrenzt, ohne Ausnahme bei Lesefehlern.</summary>
public sealed class Sha256FileHasherTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "fw-hash-" + Guid.NewGuid().ToString("N"));
    private readonly Sha256FileHasher _sut = new();

    public Sha256FileHasherTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void Hash_istSha256InHexKlein()
    {
        var file = Path.Combine(_dir, "a.txt");
        File.WriteAllText(file, "hallo");

        var hash = _sut.Hash(file, 5, CancellationToken.None);

        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData("hallo"u8)), hash);
    }

    [Fact]
    public void FehlendeDatei_liefertNull_ohneAusnahme() =>
        Assert.Null(_sut.Hash(Path.Combine(_dir, "weg.txt"), 5, CancellationToken.None));

    [Fact]
    public void DateiDieNachDemAuflistenWuchs_liefertNull_stattUnbegrenztZuLesen()
    {
        var file = Path.Combine(_dir, "a.txt");
        File.WriteAllText(file, "0123456789");

        Assert.Null(_sut.Hash(file, 3, CancellationToken.None));
    }

    [Fact]
    public void Verzeichnis_liefertNull() => Assert.Null(_sut.Hash(_dir, 0, CancellationToken.None));

    [Fact]
    public void Symlink_wirdNichtGefolgt()
    {
        if (OperatingSystem.IsWindows())
            return;
        var target = Path.Combine(_dir, "ziel.txt");
        File.WriteAllText(target, "x");
        var link = Path.Combine(_dir, "link.txt");
        File.CreateSymbolicLink(link, target);

        Assert.Null(_sut.Hash(link, 1, CancellationToken.None));
    }

    [Fact]
    public void Abbruch_wirdWeitergereicht()
    {
        var file = Path.Combine(_dir, "a.txt");
        File.WriteAllText(file, "x");
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.Throws<OperationCanceledException>(() => _sut.Hash(file, 1, cts.Token));
    }
}

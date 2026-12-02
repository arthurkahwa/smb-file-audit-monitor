using SmbFileAuditMonitor.Shared.Pipeline;

namespace SmbFileAuditMonitor.Shared.Tests.Recovery;

/// <summary>Echte Auflistung: Fehler einzelner Verzeichnisse werden gemeldet statt verschluckt (Spec 3b.7).</summary>
public sealed class FileSystemDirectoryScannerTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "fw-scan-" + Guid.NewGuid().ToString("N"));
    private readonly FileSystemDirectoryScanner _sut = new();

    public FileSystemDirectoryScannerTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        var locked = Path.Combine(_root, "locked");
        if (Directory.Exists(locked))
            TryUnlock(locked);
        Directory.Delete(_root, recursive: true);
    }

    private static void TryUnlock(string dir)
    {
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    [Fact]
    public void ListetDateienUndOrdnerRekursiv_ohneFehler()
    {
        Directory.CreateDirectory(Path.Combine(_root, "sub"));
        File.WriteAllText(Path.Combine(_root, "a.txt"), "x");
        File.WriteAllText(Path.Combine(_root, "sub", "b.txt"), "x");

        var result = _sut.Scan(_root, CancellationToken.None);

        Assert.Empty(result.FailedDirectories);
        Assert.Equal(
            [Path.Combine(_root, "a.txt"), Path.Combine(_root, "sub"), Path.Combine(_root, "sub", "b.txt")],
            result.Entries.Select(e => e.Path).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void FehlendeWurzel_wirftDirectoryNotFound() =>
        Assert.Throws<DirectoryNotFoundException>(() => _sut.Scan(Path.Combine(_root, "gibt-es-nicht"), CancellationToken.None));

    [Fact]
    public void NichtLesbaresUnterverzeichnis_wirdGemeldet_Geschwister_bleiben()
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root")
            return;
        var locked = Path.Combine(_root, "locked");
        Directory.CreateDirectory(locked);
        File.WriteAllText(Path.Combine(locked, "x.txt"), "x");
        File.WriteAllText(Path.Combine(_root, "ok.txt"), "x");
        File.SetUnixFileMode(locked, UnixFileMode.None);

        var result = _sut.Scan(_root, CancellationToken.None);

        Assert.Equal([locked], result.FailedDirectories);
        Assert.Contains(result.Entries, e => e.Path == Path.Combine(_root, "ok.txt"));
        Assert.DoesNotContain(result.Entries, e => e.Path.EndsWith("x.txt", StringComparison.Ordinal));
    }

    [Fact]
    public void LiefertGroesseUndArtDerEintraege()
    {
        Directory.CreateDirectory(Path.Combine(_root, "sub"));
        File.WriteAllText(Path.Combine(_root, "a.txt"), "12345");

        var result = _sut.Scan(_root, CancellationToken.None);

        var file = result.Entries.Single(e => e.Path.EndsWith("a.txt", StringComparison.Ordinal));
        Assert.Equal(5, file.Length);
        Assert.False(file.IsDirectory);
        Assert.False(file.IsReparsePoint);
        var dir = result.Entries.Single(e => e.Path.EndsWith("sub", StringComparison.Ordinal));
        Assert.True(dir.IsDirectory);
        Assert.Equal(0, dir.Length);
    }

    [Fact]
    public void SymbolischeVerknuepfung_wirdAlsReparsePointGemeldet_nichtBetreten()
    {
        if (OperatingSystem.IsWindows())
            return;
        var target = Path.Combine(_root, "ziel");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, "x.txt"), "x");
        Directory.CreateSymbolicLink(Path.Combine(_root, "link"), target);

        var result = _sut.Scan(_root, CancellationToken.None);

        Assert.True(result.Entries.Single(e => e.Path.EndsWith("link", StringComparison.Ordinal)).IsReparsePoint);
        Assert.Single(result.Entries, e => e.Path.EndsWith("x.txt", StringComparison.Ordinal));
    }
}

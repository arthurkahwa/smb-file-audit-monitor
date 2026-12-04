using SmbFileAuditMonitor.WebApp.Ml;

namespace SmbFileAuditMonitor.WebApp.Tests.Ml;

/// <summary>Modellverzeichnis außerhalb von Windows: nur 0700, keine Links (Windows-ACL-Logik: SecretDirectoryPolicyTests).</summary>
public sealed class ModelDirectoryGuardTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sfam-guard-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }

    [Fact]
    public void Legt_Verzeichnis_mit_0700_an()
    {
        if (OperatingSystem.IsWindows())
            return;
        var dir = Path.Combine(_root, "ml-models");
        Directory.CreateDirectory(_root);

        new PosixModelDirectoryGuard().EnsureSecure(dir);

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, new DirectoryInfo(dir).UnixFileMode);
    }

    [Fact]
    public void Lehnt_offenes_Verzeichnis_ab()
    {
        if (OperatingSystem.IsWindows())
            return;
        Directory.CreateDirectory(_root);
        File.SetUnixFileMode(_root, (UnixFileMode)Convert.ToInt32("777", 8));

        Assert.Throws<InvalidOperationException>(() => new PosixModelDirectoryGuard().EnsureSecure(_root));
    }

    [Fact]
    public void Lehnt_symbolischen_Link_ab()
    {
        if (OperatingSystem.IsWindows())
            return;
        var target = Path.Combine(_root, "ziel");
        Directory.CreateDirectory(target, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var link = Path.Combine(_root, "link");
        Directory.CreateSymbolicLink(link, target);

        Assert.Throws<InvalidOperationException>(() => new PosixModelDirectoryGuard().EnsureSecure(link));
    }
}

using SmbFileAuditMonitor.Shared.Shares;

namespace SmbFileAuditMonitor.WatcherService.Tests.Shares;

/// <summary>
/// Auswertung der <c>NetShareGetInfo</c>-Antwort (Status, <c>shi2_type</c>, <c>shi2_path</c>) ohne P/Invoke,
/// UNC-Zerlegung und die statische Zuordnung für den Mac.
/// </summary>
public class ShareResolutionTests
{
    [Fact]
    public void Plattenfreigabe_liefert_den_lokalen_Pfad()
    {
        var r = ShareInfoInterpreter.Interpret("folderwatcher", status: 0, shareType: 0, path: @"C:\Shares\folderwatcher\");

        Assert.True(r.IsResolved);
        Assert.Equal(@"C:\Shares\folderwatcher", r.LocalPath);
        Assert.Null(r.Error);
    }

    [Fact]
    public void Laufwerkswurzel_behält_den_Backslash()
    {
        var r = ShareInfoInterpreter.Interpret("D$", status: 0, shareType: 0x80000000, path: @"D:\");

        Assert.Equal(@"D:\", r.LocalPath);
    }

    [Theory]
    [InlineData(2310u, "nicht gefunden")]
    [InlineData(5u, "Zugriff verweigert")]
    [InlineData(1234u, "1234")]
    public void Fehlerstatus_wird_beschrieben(uint status, string fragment)
    {
        var r = ShareInfoInterpreter.Interpret("finance", status, 0, null);

        Assert.False(r.IsResolved);
        Assert.Null(r.LocalPath);
        Assert.Contains(fragment, r.Error, StringComparison.Ordinal);
        Assert.Contains("finance", r.Error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1u)] // Druckerwarteschlange
    [InlineData(2u)] // Gerät
    [InlineData(0x80000003u)] // IPC$
    public void Keine_Plattenfreigabe_wird_abgelehnt(uint type)
    {
        var r = ShareInfoInterpreter.Interpret("IPC$", 0, type, null);

        Assert.False(r.IsResolved);
        Assert.Contains("keine Dateifreigabe", r.Error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Fehlender_Pfad_wird_abgelehnt(string? path)
    {
        var r = ShareInfoInterpreter.Interpret("finance", 0, 0, path);

        Assert.False(r.IsResolved);
        Assert.Contains("keinen lokalen Pfad", r.Error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"\\util01\folderwatcher", "util01", "folderwatcher")]
    [InlineData(@"\\util01\folderwatcher\", "util01", "folderwatcher")]
    [InlineData(@"\\FS01.lab.local\Finance\Sub\a.txt", "FS01.lab.local", "Finance")]
    public void Unc_wird_zerlegt(string unc, string server, string share)
    {
        Assert.True(UncPath.TryParse(unc, out var s, out var n));
        Assert.Equal(server, s);
        Assert.Equal(share, n);
    }

    [Theory]
    [InlineData(@"C:\Shares\x")]
    [InlineData(@"\\util01")]
    [InlineData(@"\\util01\")]
    [InlineData(@"\\?\C:\x")]
    [InlineData("")]
    public void Kein_Unc(string raw)
    {
        Assert.False(UncPath.TryParse(raw, out _, out _));
    }

    [Fact]
    public void Statische_Zuordnung_ignoriert_Groß_Kleinschreibung()
    {
        var resolver = new StaticMapShareResolver(new Dictionary<string, string> { ["Finance"] = @"D:\Shares\Finance" });

        Assert.Equal(@"D:\Shares\Finance", resolver.Resolve("finance").LocalPath);
        var missing = resolver.Resolve("hr");
        Assert.False(missing.IsResolved);
        Assert.Contains("hr", missing.Error, StringComparison.Ordinal);
    }
}

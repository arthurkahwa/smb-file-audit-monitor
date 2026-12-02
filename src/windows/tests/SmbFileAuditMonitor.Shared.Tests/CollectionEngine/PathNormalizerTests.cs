using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Tests für die Pfadnormalisierung und UNC↔lokal-Abbildung (Spec 3b.1).
/// </summary>
public class PathNormalizerTests
{
    private static PathNormalizer Create() => new(new Dictionary<string, string>
    {
        [@"\\FS01\Finance"] = @"D:\Shares\Finance",
        [@"\\FS01\Legal"] = @"E:\Legal",
    });

    [Theory]
    [InlineData(@"D:\Shares\Finance\Report.xlsx", @"d:\shares\finance\report.xlsx")]
    [InlineData(@"\\?\D:\Shares\Finance\Report.xlsx", @"d:\shares\finance\report.xlsx")]
    [InlineData(@"D:\Shares\\Finance\\\Report.xlsx", @"d:\shares\finance\report.xlsx")]
    [InlineData(@"D:\Shares\Finance\", @"d:\shares\finance")]
    [InlineData(@"D:/Shares/Finance/Report.xlsx", @"d:\shares\finance\report.xlsx")]
    [InlineData(@"D:\", @"d:\")]
    public void Canonical_NormalisiertLokalePfade(string raw, string expected)
    {
        Assert.Equal(expected, Create().Canonical(raw));
    }

    [Fact]
    public void Canonical_NormalisiertUnicodeNachNfc()
    {
        // „ä“ einmal vorkomponiert (NFC), einmal als a + kombinierendes Trema (NFD)
        var nfc = "D:\\Shares\\Finance\\M\u00e4rz.docx";
        var nfd = "D:\\Shares\\Finance\\Ma\u0308rz.docx";

        Assert.Equal(Create().Canonical(nfc), Create().Canonical(nfd));
    }

    [Theory]
    [InlineData(@"\\FS01\Finance\Report.xlsx")]
    [InlineData(@"\\fs01\finance\Report.xlsx")]
    [InlineData(@"\\?\UNC\FS01\Finance\Report.xlsx")]
    public void Canonical_UncUndLokalErgebenGleichenSchluessel(string unc)
    {
        var sut = Create();

        Assert.Equal(sut.Canonical(@"D:\Shares\Finance\Report.xlsx"), sut.Canonical(unc));
    }

    [Fact]
    public void Canonical_UnbekannteFreigabe_BleibtUncPfad()
    {
        Assert.Equal(@"\\fs02\other\a.txt", Create().Canonical(@"\\FS02\Other\a.txt"));
    }

    [Fact]
    public void Canonical_PraefixAehnlicheFreigabe_WirdNichtFalschAbgebildet()
    {
        Assert.Equal(@"\\fs01\financeold\a.txt", Create().Canonical(@"\\FS01\FinanceOld\a.txt"));
    }

    [Theory]
    [InlineData(@"\\FS01\Finance", @"D:\Shares\Finance")]
    [InlineData(@"\\fs01\finance\", @"D:\Shares\Finance")]
    [InlineData(@"\\FS01\Finance\Sub\x.txt", @"D:\Shares\Finance\Sub\x.txt")]
    public void TryResolveLocalPath_BekannteFreigabe(string unc, string expected)
    {
        Assert.True(Create().TryResolveLocalPath(unc, out var local));
        Assert.Equal(expected, local);
    }

    [Fact]
    public void TryResolveLocalPath_UnbekannteFreigabe_LiefertFalse()
    {
        Assert.False(Create().TryResolveLocalPath(@"\\FS02\Other", out var local));
        Assert.Equal(string.Empty, local);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Canonical_LeererPfad_WirftException(string raw)
    {
        Assert.Throws<ArgumentException>(() => Create().Canonical(raw));
    }

    [Fact]
    public void Canonical_NutztLangpfadAufloeserFuer83Namen()
    {
        var sut = new PathNormalizer(
            new Dictionary<string, string>(),
            new FakeLongPathResolver(@"D:\PROGRA~1\x.txt", @"D:\Program Files\x.txt"));

        Assert.Equal(@"d:\program files\x.txt", sut.Canonical(@"D:\PROGRA~1\x.txt"));
    }

    private sealed class FakeLongPathResolver(string shortPath, string longPath) : ILongPathResolver
    {
        public string Expand(string path) => path == shortPath ? longPath : path;
    }
}

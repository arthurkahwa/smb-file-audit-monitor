using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.WatcherService.Tests.Paths;

/// <summary>Expansion von 8.3-Kurznamen ohne echtes <c>GetLongPathName</c> (Fake über Wörterbuch).</summary>
public class LongPathExpansionTests
{
    private readonly List<string> _calls = [];

    private Func<string, string?> Native(Dictionary<string, string> known) => p =>
    {
        _calls.Add(p);
        return known.TryGetValue(p, out var expanded) ? expanded : null;
    };

    [Fact]
    public void Ohne_Tilde_wird_nativ_nicht_aufgerufen()
    {
        var result = LongPathExpansion.Expand(@"D:\Shares\Finance\Bericht.docx", Native([]));

        Assert.Equal(@"D:\Shares\Finance\Bericht.docx", result);
        Assert.Empty(_calls);
    }

    [Fact]
    public void Vollständiger_Pfad_wird_expandiert()
    {
        var native = Native(new() { [@"D:\Shares\FINANC~1\BERICH~1.DOC"] = @"D:\Shares\Finanzen 2026\Bericht Q1.docx" });

        var result = LongPathExpansion.Expand(@"D:\Shares\FINANC~1\BERICH~1.DOC", native);

        Assert.Equal(@"D:\Shares\Finanzen 2026\Bericht Q1.docx", result);
        Assert.Single(_calls);
    }

    [Fact]
    public void Gelöschtes_Blatt_expandiert_den_Elternordner_und_hängt_den_Rest_an()
    {
        var native = Native(new() { [@"D:\Shares\FINANC~1"] = @"D:\Shares\Finanzen 2026" });

        var result = LongPathExpansion.Expand(@"D:\Shares\FINANC~1\Unter\alt.txt", native);

        Assert.Equal(@"D:\Shares\Finanzen 2026\Unter\alt.txt", result);
        Assert.Equal([@"D:\Shares\FINANC~1\Unter\alt.txt", @"D:\Shares\FINANC~1\Unter", @"D:\Shares\FINANC~1"], _calls);
    }

    [Fact]
    public void Nichts_auflösbar_liefert_den_Pfad_unverändert()
    {
        var result = LongPathExpansion.Expand(@"D:\FINANC~1\a.txt", Native([]));

        Assert.Equal(@"D:\FINANC~1\a.txt", result);
        // Präfixe ohne Kurznamen-Segment werden nicht mehr nachgefragt
        Assert.Equal([@"D:\FINANC~1\a.txt", @"D:\FINANC~1"], _calls);
    }

    [Fact]
    public void Erweiterte_Präfixe_bleiben_erhalten()
    {
        var native = Native(new() { [@"\\?\D:\FINANC~1"] = @"\\?\D:\Finanzen" });

        var result = LongPathExpansion.Expand(@"\\?\D:\FINANC~1\neu.txt", native);

        Assert.Equal(@"\\?\D:\Finanzen\neu.txt", result);
    }

    [Theory]
    [InlineData(@"C:\a\b", @"\\?\C:\a\b")]
    [InlineData(@"\\srv\share\x", @"\\?\UNC\srv\share\x")]
    [InlineData(@"\\?\C:\a", @"\\?\C:\a")]
    [InlineData(@"\\?\UNC\srv\share", @"\\?\UNC\srv\share")]
    public void ToExtended(string input, string expected) =>
        Assert.Equal(expected, LongPathExpansion.ToExtended(input));

    [Theory]
    [InlineData(@"\\?\C:\a", @"C:\a")]
    [InlineData(@"\\?\UNC\srv\share\x", @"\\srv\share\x")]
    [InlineData(@"C:\a", @"C:\a")]
    [InlineData(@"\\srv\share", @"\\srv\share")]
    public void FromExtended(string input, string expected) =>
        Assert.Equal(expected, LongPathExpansion.FromExtended(input));

    [Fact]
    public void Leerer_Pfad_wirft()
    {
        Assert.Throws<ArgumentException>(() => LongPathExpansion.Expand("", Native([])));
    }
}

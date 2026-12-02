using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;

namespace SmbFileAuditMonitor.Shared.Tests.Pipeline;

/// <summary>Zuordnung kanonischer Pfade zu überwachten Freigaben (längster Präfix, Segmentgrenze).</summary>
public class ShareOriginResolverTests
{
    private static readonly EventOrigin Finance = new("FS01", 1, 10);
    private static readonly EventOrigin FinanceArchive = new("FS01", 1, 11);

    private readonly ShareOriginResolver _sut = new(
        new PathNormalizer(new Dictionary<string, string>()),
        [
            KeyValuePair.Create(@"D:\Shares\Finance\", Finance),
            KeyValuePair.Create(@"D:\Shares\Finance\Archiv", FinanceArchive),
        ]);

    [Theory]
    [InlineData(@"d:\shares\finance", 10)]
    [InlineData(@"d:\shares\finance\report.xlsx", 10)]
    [InlineData(@"d:\shares\finance\archiv\2025\a.pdf", 11)]
    [InlineData(@"d:\shares\finance\archivalt\a.pdf", 10)]
    public void Treffer_LaengsterPraefix(string path, int shareId)
    {
        Assert.True(_sut.TryResolve(path, out var origin));
        Assert.Equal(shareId, origin.MonitoredShareId);
    }

    [Theory]
    [InlineData(@"d:\shares\financeold\a.txt")]
    [InlineData(@"c:\windows\system32\x.dll")]
    public void KeinTreffer_AusserhalbDerFreigaben(string path)
    {
        Assert.False(_sut.TryResolve(path, out _));
    }
}

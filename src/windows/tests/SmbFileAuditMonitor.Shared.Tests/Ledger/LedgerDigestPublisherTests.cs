using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.Ledger;

namespace SmbFileAuditMonitor.Shared.Tests.Ledger;

/// <summary>Erzeugt Digests und legt sie auf dem WORM-Share ab (Issue #28, Spec 0.6.3).</summary>
public class LedgerDigestPublisherTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 3, 1, 12, 30, 0, TimeSpan.Zero));

    [Fact]
    public async Task Digest_wirdMitZeitstempelAufDemWormShareAbgelegt()
    {
        var store = new FakeDigestStore();

        var path = await new LedgerDigestPublisher(new FakeDigestSource("""{"block_id":9}"""), store, _time).PublishAsync(CancellationToken.None);

        Assert.Equal("digest-1.json", path);
        var written = Assert.Single(store.Written);
        Assert.Equal(_time.GetUtcNow().UtcDateTime, written.On);
        Assert.Equal("""{"block_id":9}""", written.Json);
    }

    [Fact]
    public async Task FehlerDerQuelle_wirdWeitergegeben_nichts_wirdGeschrieben()
    {
        var store = new FakeDigestStore();
        var source = new FakeDigestSource { Failure = new InvalidOperationException("kein Block") };

        await Assert.ThrowsAsync<InvalidOperationException>(() => new LedgerDigestPublisher(source, store, _time).PublishAsync(CancellationToken.None));

        Assert.Empty(store.Written);
    }
}

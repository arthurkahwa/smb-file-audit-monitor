using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Tests für den LRU-Cache hinter <c>RecentPaths</c> (Spec 3b.3).
/// </summary>
public class LruCacheTests
{
    [Fact]
    public void Set_UeberKapazitaet_VerdraengtAeltestenEintrag()
    {
        var sut = new LruCache<string, int>(2);
        sut.Set("a", 1);
        sut.Set("b", 2);
        sut.Set("c", 3);

        Assert.False(sut.TryGet("a", out _));
        Assert.Equal(2, sut.Count);
    }

    [Fact]
    public void TryGet_MachtEintragZumJuengsten()
    {
        var sut = new LruCache<string, int>(2);
        sut.Set("a", 1);
        sut.Set("b", 2);
        sut.TryGet("a", out _);
        sut.Set("c", 3);

        Assert.True(sut.TryGet("a", out var a));
        Assert.Equal(1, a);
        Assert.False(sut.TryGet("b", out _));
    }

    [Fact]
    public void Set_VorhandenerSchluessel_AktualisiertWert()
    {
        var sut = new LruCache<string, int>(2, StringComparer.OrdinalIgnoreCase);
        sut.Set("a", 1);
        sut.Set("A", 5);

        Assert.True(sut.TryGet("a", out var v));
        Assert.Equal(5, v);
        Assert.Equal(1, sut.Count);
    }

    [Fact]
    public void Konstruktor_KapazitaetNull_WirftException()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new LruCache<string, int>(0));
    }
}

using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>
/// Tests für die Drain-Seite der Pseudonymisierung (#40): ausstehende Identitäten werden nach
/// <c>DataSubjects</c> übertragen und danach aus dem Puffer gelöscht; <c>SubjectKey</c> → <c>SubjectId</c>.
/// </summary>
public class SubjectKeyResolverTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly InMemoryPendingIdentityStore _pending = new();
    private readonly InMemoryDataSubjectStore _store = new();
    private readonly SubjectKeyResolver _sut;

    public SubjectKeyResolverTests()
    {
        _sut = new SubjectKeyResolver(_pending, _store, batchSize: 1);
    }

    [Fact]
    public async Task Flush_UebertraegtAlleIdentitaeten_PufferDanachLeer()
    {
        await _pending.PutAsync("key-a", Alice, T0, CancellationToken.None);
        await _pending.PutAsync("key-b", Bob, T0.AddMinutes(1), CancellationToken.None);

        var flushed = await _sut.FlushPendingIdentitiesAsync(CancellationToken.None);

        Assert.Equal(2, flushed);
        Assert.Equal(0, _pending.Count);
        Assert.Equal(Alice, _store.Rows[_store.IdOf("key-a")!.Value].Identity);
        Assert.Equal(T0.AddMinutes(1), _store.Rows[_store.IdOf("key-b")!.Value].LastSeen);
    }

    [Fact]
    public async Task Flush_SqlAusfall_IdentitaetBleibtImPuffer()
    {
        await _pending.PutAsync("key-a", Alice, T0, CancellationToken.None);
        _store.Fail = true;

        await Assert.ThrowsAsync<TimeoutException>(() => _sut.FlushPendingIdentitiesAsync(CancellationToken.None));

        Assert.Equal(1, _pending.Count);
    }

    [Fact]
    public async Task Flush_SidKonflikt_VerwirftEintragOhneDieAnderenZuBlockieren()
    {
        await _pending.PutAsync("key-a", Alice, T0, CancellationToken.None);
        await _pending.PutAsync("key-b", Bob, T0, CancellationToken.None);
        _store.Conflicts.Add("key-a");

        var flushed = await _sut.FlushPendingIdentitiesAsync(CancellationToken.None);

        Assert.Equal(1, flushed);
        Assert.Equal(0, _pending.Count);
        Assert.Null(_store.IdOf("key-a"));
        Assert.NotNull(_store.IdOf("key-b"));
    }

    [Fact]
    public async Task Flush_GeschreddertesSubjekt_ErhaeltKeineIdentitaetZurueck_PufferTrotzdemLeer()
    {
        var id = await _store.UpsertAsync("key-a", Alice, T0, CancellationToken.None);
        _store.Shred(id);
        await _pending.PutAsync("key-a", Alice, T0.AddDays(1), CancellationToken.None);

        await _sut.FlushPendingIdentitiesAsync(CancellationToken.None);

        Assert.Null(_store.Rows[id].Identity);
        Assert.True(_store.Rows[id].Erased);
        Assert.Equal(0, _pending.Count);
    }

    [Fact]
    public async Task Resolve_BekannteSchluessel_Ids_UnbekannteFehlen()
    {
        var a = await _store.UpsertAsync("key-a", Alice, T0, CancellationToken.None);

        var ids = await _sut.ResolveAsync(["key-a", SubjectPseudonymizer.UnknownSubjectKey, "fehlt"], CancellationToken.None);

        Assert.Equal(a, ids["key-a"]);
        Assert.Equal(InMemoryDataSubjectStore.UnknownId, ids[SubjectPseudonymizer.UnknownSubjectKey]);
        Assert.False(ids.ContainsKey("fehlt"));
    }

    [Fact]
    public async Task Resolve_Cache_NurEinStorezugriffJeSchluessel()
    {
        await _store.UpsertAsync("key-a", Alice, T0, CancellationToken.None);

        await _sut.ResolveAsync(["key-a"], CancellationToken.None);
        await _sut.ResolveAsync(["key-a"], CancellationToken.None);

        Assert.Equal(1, _store.Finds);
    }

    [Fact]
    public async Task Resolve_NachFlush_AusCache_OhneFind()
    {
        await _pending.PutAsync("key-a", Alice, T0, CancellationToken.None);
        await _sut.FlushPendingIdentitiesAsync(CancellationToken.None);

        var ids = await _sut.ResolveAsync(["key-a"], CancellationToken.None);

        Assert.Equal(_store.IdOf("key-a"), ids["key-a"]);
        Assert.Equal(0, _store.Finds);
    }

    [Fact]
    public async Task Resolve_SqlAusfall_WirftTransientenFehler()
    {
        _store.Fail = true;

        await Assert.ThrowsAsync<TimeoutException>(() => _sut.ResolveAsync(["key-a"], CancellationToken.None));
    }
}

using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>
/// Tests für die Auflösung Klaridentität → Pseudonym <c>SubjectId</c> (Spec 3b.4 Punkt 3, 10.1).
/// </summary>
public class SubjectResolverTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly byte[] Key = "0123456789abcdef0123456789abcdef"u8.ToArray();
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly InMemoryDataSubjectStore _store = new();
    private readonly SubjectResolver _sut;

    public SubjectResolverTests()
    {
        _sut = new SubjectResolver(new SubjectKeyHasher(Key), _store, _clock, TimeSpan.FromHours(1));
    }

    // ------------------------------------------------------------------ SubjectKeyHasher

    [Fact]
    public void Hasher_IstDeterministischUndHex()
    {
        var hasher = new SubjectKeyHasher(Key);

        Assert.Equal(hasher.ComputeKey(Alice.Sid), hasher.ComputeKey(Alice.Sid));
        Assert.Matches("^[0-9a-f]{64}$", hasher.ComputeKey(Alice.Sid));
    }

    [Fact]
    public void Hasher_SidGrossKleinschreibungEgal()
    {
        var hasher = new SubjectKeyHasher(Key);

        Assert.Equal(hasher.ComputeKey("S-1-5-21-1-2-3-1001"), hasher.ComputeKey("s-1-5-21-1-2-3-1001"));
    }

    [Fact]
    public void Hasher_AndererSchluessel_AnderesPseudonym()
    {
        var other = new SubjectKeyHasher("ffffffffffffffffffffffffffffffff"u8.ToArray());

        Assert.NotEqual(new SubjectKeyHasher(Key).ComputeKey(Alice.Sid), other.ComputeKey(Alice.Sid));
    }

    [Fact]
    public void Hasher_ZuKurzerSchluessel_WirftException()
    {
        Assert.Throws<ArgumentException>(() => new SubjectKeyHasher(new byte[16]));
    }

    [Fact]
    public void Hasher_KollidiertNichtMitReserviertenSchluesseln()
    {
        var key = new SubjectKeyHasher(Key).ComputeKey("UNKNOWN");

        Assert.NotEqual(SubjectResolver.UnknownSubjectKey, key);
    }

    // ------------------------------------------------------------------ Resolver

    [Fact]
    public async Task Resolve_OhneSubjekt_LiefertReserviertesUnknown()
    {
        var id = await _sut.ResolveAsync(null, T0, CancellationToken.None);

        Assert.Equal(InMemoryDataSubjectStore.UnknownId, id);
        Assert.Equal(0, _store.Upserts);
    }

    [Fact]
    public async Task Resolve_FehlendesUnknownImStore_WirftException()
    {
        var store = new InMemoryDataSubjectStore(seedUnknown: false);
        var sut = new SubjectResolver(new SubjectKeyHasher(Key), store, _clock, TimeSpan.FromHours(1));

        await Assert.ThrowsAsync<InvalidOperationException>(() => sut.ResolveAsync(null, T0, CancellationToken.None));
    }

    [Fact]
    public async Task Resolve_NeuesSubjekt_LegtDataSubjectMitHmacSchluesselAn()
    {
        var id = await _sut.ResolveAsync(Alice, T0, CancellationToken.None);

        var row = _store.Rows[id];
        Assert.Equal(new SubjectKeyHasher(Key).ComputeKey(Alice.Sid), row.SubjectKey);
        Assert.Equal(Alice, row.Identity);
        Assert.Equal(T0, row.LastSeen);
    }

    [Fact]
    public async Task Resolve_VerschiedeneSubjekte_VerschiedeneIds_GleicheSubjekte_GleicheId()
    {
        var a1 = await _sut.ResolveAsync(Alice, T0, CancellationToken.None);
        var b = await _sut.ResolveAsync(Bob, T0, CancellationToken.None);
        var a2 = await _sut.ResolveAsync(Alice with { UserName = @"LAB\alice.renamed" }, T0, CancellationToken.None);

        Assert.NotEqual(a1, b);
        Assert.Equal(a1, a2);
    }

    [Fact]
    public async Task Resolve_CacheTreffer_InnerhalbRefresh_KeinWeitererStorezugriff()
    {
        await _sut.ResolveAsync(Alice, T0, CancellationToken.None);
        _clock.Advance(TimeSpan.FromMinutes(59));
        await _sut.ResolveAsync(Alice, T0.AddMinutes(59), CancellationToken.None);

        Assert.Equal(1, _store.Upserts);
    }

    [Fact]
    public async Task Resolve_NachRefreshIntervall_AktualisiertLastSeen()
    {
        var id = await _sut.ResolveAsync(Alice, T0, CancellationToken.None);
        _clock.Advance(TimeSpan.FromHours(1));
        await _sut.ResolveAsync(Alice, T0.AddHours(1), CancellationToken.None);

        Assert.Equal(2, _store.Upserts);
        Assert.Equal(T0.AddHours(1), _store.Rows[id].LastSeen);
    }

    /// <summary>In-Memory-Ersatz für die SQL-Tabelle <c>DataSubjects</c>.</summary>
    internal sealed class InMemoryDataSubjectStore : IDataSubjectStore
    {
        public const long UnknownId = 1;
        private long _nextId = 100;

        public InMemoryDataSubjectStore(bool seedUnknown = true)
        {
            if (seedUnknown)
                Rows[UnknownId] = new Row(SubjectResolver.UnknownSubjectKey, null, T0);
        }

        public Dictionary<long, Row> Rows { get; } = [];
        public int Upserts { get; private set; }

        public Task<long?> FindIdAsync(string subjectKey, CancellationToken ct) =>
            Task.FromResult<long?>(Rows.FirstOrDefault(r => r.Value.SubjectKey == subjectKey).Key is var id && id != 0 ? id : null);

        public Task<long> UpsertAsync(string subjectKey, SubjectIdentity identity, DateTime seenUtc, CancellationToken ct)
        {
            Upserts++;
            var existing = Rows.FirstOrDefault(r => r.Value.SubjectKey == subjectKey);
            var id = existing.Key != 0 ? existing.Key : _nextId++;
            Rows[id] = new Row(subjectKey, identity, seenUtc);
            return Task.FromResult(id);
        }

        internal sealed record Row(string SubjectKey, SubjectIdentity? Identity, DateTime LastSeen);
    }
}

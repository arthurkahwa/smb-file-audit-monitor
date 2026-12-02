using System.Security.Cryptography;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>
/// Tests für den lokalen, verschlüsselten Identitätspuffer (#40): Klaridentität liegt dort nur bis zum
/// Upsert nach <c>DataSubjects</c>.
/// </summary>
public sealed class SqlitePendingIdentityStoreTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly byte[] Key = "0123456789abcdef0123456789abcdef"u8.ToArray();
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly string _dir = Directory.CreateTempSubdirectory("sfam-ident-").FullName;
    private readonly AesGcmIdentityProtector _protector = new(Key);

    public void Dispose()
    {
        _protector.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private SqlitePendingIdentityStore Open(IIdentityProtector? protector = null) =>
        new(new PendingIdentityStoreOptions { Path = Path.Combine(_dir, "identities.db") }, protector ?? _protector);

    [Fact]
    public async Task Put_UndLesen_LiefertIdentitaetZurueck()
    {
        using var sut = Open();

        await sut.PutAsync("key-a", Alice, T0, CancellationToken.None);
        await sut.PutAsync("key-b", Bob, T0.AddMinutes(1), CancellationToken.None);

        var all = await sut.ReadBatchAsync(10, CancellationToken.None);
        Assert.Equal(2, sut.Count);
        Assert.Equal(["key-a", "key-b"], all.Select(p => p.SubjectKey));
        Assert.Equal(Alice, all[0].Identity);
        Assert.Equal(T0, all[0].LastSeen);
        Assert.Equal(Bob, all[1].Identity);
    }

    [Fact]
    public async Task Put_GleicherSchluessel_EineZeile_NeuesteIdentitaet_LastSeenNieRueckwaerts()
    {
        using var sut = Open();

        await sut.PutAsync("key-a", Alice, T0.AddHours(1), CancellationToken.None);
        await sut.PutAsync("key-a", Alice with { UserName = @"LAB\alice.neu" }, T0, CancellationToken.None);

        var p = Assert.Single(await sut.ReadBatchAsync(10, CancellationToken.None));
        Assert.Equal(@"LAB\alice.neu", p.Identity.UserName);
        Assert.Equal(T0.AddHours(1), p.LastSeen);
        Assert.Equal(1, sut.Count);
    }

    [Fact]
    public async Task Read_RespektiertMaximum()
    {
        using var sut = Open();
        await sut.PutAsync("key-a", Alice, T0, CancellationToken.None);
        await sut.PutAsync("key-b", Bob, T0, CancellationToken.None);

        Assert.Single(await sut.ReadBatchAsync(1, CancellationToken.None));
    }

    [Fact]
    public async Task Remove_UnveraendertesElement_PufferLeer()
    {
        using var sut = Open();
        await sut.PutAsync("key-a", Alice, T0, CancellationToken.None);
        var p = Assert.Single(await sut.ReadBatchAsync(10, CancellationToken.None));

        await sut.RemoveAsync(p, CancellationToken.None);

        Assert.Empty(await sut.ReadBatchAsync(10, CancellationToken.None));
        Assert.Equal(0, sut.Count);
    }

    [Fact]
    public async Task Remove_NachZwischenzeitlichemPut_BleibtErhalten()
    {
        using var sut = Open();
        await sut.PutAsync("key-a", Alice, T0, CancellationToken.None);
        var stale = Assert.Single(await sut.ReadBatchAsync(10, CancellationToken.None));
        await sut.PutAsync("key-a", Alice, T0.AddMinutes(5), CancellationToken.None);

        await sut.RemoveAsync(stale, CancellationToken.None);

        var p = Assert.Single(await sut.ReadBatchAsync(10, CancellationToken.None));
        Assert.Equal(T0.AddMinutes(5), p.LastSeen);
    }

    [Fact]
    public async Task Bestand_UeberlebtNeustart()
    {
        using (var first = Open())
            await first.PutAsync("key-a", Alice, T0, CancellationToken.None);

        using var sut = Open();

        Assert.Equal(1, sut.Count);
        Assert.Equal(Alice, Assert.Single(await sut.ReadBatchAsync(10, CancellationToken.None)).Identity);
    }

    [Fact]
    public async Task AndererSchluessel_KannNichtEntschluesseln()
    {
        using (var first = Open())
            await first.PutAsync("key-a", Alice, T0, CancellationToken.None);

        using var otherKey = new AesGcmIdentityProtector(new byte[32]);
        using var sut = Open(otherKey);

        await Assert.ThrowsAnyAsync<CryptographicException>(() => sut.ReadBatchAsync(10, CancellationToken.None));
    }
}

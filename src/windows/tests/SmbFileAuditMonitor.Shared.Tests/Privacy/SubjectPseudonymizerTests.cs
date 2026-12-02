using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>
/// Tests für die Pseudonymisierung im Erfassungspfad (Spec 3b.4 Punkt 3, 10.1, #40): es wird nur der
/// HMAC-<c>SubjectKey</c> berechnet und die Identität verschlüsselt lokal gepuffert – kein SQL-Zugriff.
/// </summary>
public class SubjectPseudonymizerTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly byte[] Key = "0123456789abcdef0123456789abcdef"u8.ToArray();
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly InMemoryPendingIdentityStore _pending = new();
    private readonly SubjectKeyHasher _hasher = new(Key);
    private readonly SubjectPseudonymizer _sut;

    public SubjectPseudonymizerTests()
    {
        _sut = new SubjectPseudonymizer(_hasher, _pending, _clock, TimeSpan.FromHours(1));
    }

    // ------------------------------------------------------------------ SubjectKeyHasher

    [Fact]
    public void Hasher_IstDeterministischUndHex()
    {
        Assert.Equal(_hasher.ComputeKey(Alice.Sid), _hasher.ComputeKey(Alice.Sid));
        Assert.Matches("^[0-9a-f]{64}$", _hasher.ComputeKey(Alice.Sid));
    }

    [Fact]
    public void Hasher_SidGrossKleinschreibungEgal()
    {
        Assert.Equal(_hasher.ComputeKey("S-1-5-21-1-2-3-1001"), _hasher.ComputeKey("s-1-5-21-1-2-3-1001"));
    }

    [Fact]
    public void Hasher_AndererSchluessel_AnderesPseudonym()
    {
        var other = new SubjectKeyHasher("ffffffffffffffffffffffffffffffff"u8.ToArray());

        Assert.NotEqual(_hasher.ComputeKey(Alice.Sid), other.ComputeKey(Alice.Sid));
    }

    [Fact]
    public void Hasher_ZuKurzerSchluessel_WirftException()
    {
        Assert.Throws<ArgumentException>(() => new SubjectKeyHasher(new byte[16]));
    }

    [Fact]
    public void Hasher_KollidiertNichtMitReserviertenSchluesseln()
    {
        Assert.NotEqual(SubjectPseudonymizer.UnknownSubjectKey, _hasher.ComputeKey("UNKNOWN"));
    }

    // ------------------------------------------------------------------ Pseudonymisierung

    [Fact]
    public async Task OhneSubjekt_LiefertReserviertesUnknown_OhnePuffer()
    {
        var key = await _sut.PseudonymizeAsync(null, T0, CancellationToken.None);

        Assert.Equal(SubjectPseudonymizer.UnknownSubjectKey, key);
        Assert.Equal(0, _pending.Count);
    }

    [Fact]
    public async Task NeuesSubjekt_LiefertHmacSchluessel_IdentitaetImPuffer()
    {
        var key = await _sut.PseudonymizeAsync(Alice, T0, CancellationToken.None);

        Assert.Equal(_hasher.ComputeKey(Alice.Sid), key);
        var p = Assert.Single(await _pending.ReadBatchAsync(10, CancellationToken.None));
        Assert.Equal(key, p.SubjectKey);
        Assert.Equal(Alice, p.Identity);
        Assert.Equal(T0, p.LastSeen);
    }

    [Fact]
    public async Task VerschiedeneSubjekte_VerschiedeneSchluessel_GleicheSid_GleicherSchluessel()
    {
        var a1 = await _sut.PseudonymizeAsync(Alice, T0, CancellationToken.None);
        var b = await _sut.PseudonymizeAsync(Bob, T0, CancellationToken.None);
        var a2 = await _sut.PseudonymizeAsync(Alice with { UserName = @"LAB\alice.renamed" }, T0, CancellationToken.None);

        Assert.NotEqual(a1, b);
        Assert.Equal(a1, a2);
    }

    [Fact]
    public async Task CacheTreffer_InnerhalbRefresh_KeinWeitererPufferzugriff()
    {
        await _sut.PseudonymizeAsync(Alice, T0, CancellationToken.None);
        _clock.Advance(TimeSpan.FromMinutes(59));
        await _sut.PseudonymizeAsync(Alice, T0.AddMinutes(59), CancellationToken.None);

        Assert.Equal(1, _pending.Puts);
    }

    [Fact]
    public async Task NachRefreshIntervall_SchreibtLastSeenErneut()
    {
        await _sut.PseudonymizeAsync(Alice, T0, CancellationToken.None);
        _clock.Advance(TimeSpan.FromHours(1));
        await _sut.PseudonymizeAsync(Alice, T0.AddHours(1), CancellationToken.None);

        Assert.Equal(2, _pending.Puts);
        Assert.Equal(T0.AddHours(1), Assert.Single(await _pending.ReadBatchAsync(10, CancellationToken.None)).LastSeen);
    }

    [Fact]
    public async Task PufferFehler_WirdWeitergereicht_KeinCacheEintrag()
    {
        _pending.Fail = true;
        await Assert.ThrowsAsync<IOException>(() => _sut.PseudonymizeAsync(Alice, T0, CancellationToken.None));

        _pending.Fail = false;
        await _sut.PseudonymizeAsync(Alice, T0, CancellationToken.None);

        Assert.Equal(1, _pending.Count);
    }
}

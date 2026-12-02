using System.Security.Cryptography;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>Tests für die Verschlüsselung des Identitätspuffers (AES-GCM, auf dem Mac lauffähig).</summary>
public sealed class AesGcmIdentityProtectorTests : IDisposable
{
    private static readonly byte[] Key = "0123456789abcdef0123456789abcdef"u8.ToArray();
    private static readonly byte[] Plain = "S-1-5-21-1-2-3-1001"u8.ToArray();
    private static readonly byte[] Ad = "subject-key"u8.ToArray();

    private readonly AesGcmIdentityProtector _sut = new(Key);

    public void Dispose() => _sut.Dispose();

    [Fact]
    public void Roundtrip_LiefertKlartextZurueck()
    {
        Assert.Equal(Plain, _sut.Unprotect(_sut.Protect(Plain, Ad), Ad));
    }

    [Fact]
    public void GleicherKlartext_ErgibtVerschiedeneChiffrate()
    {
        Assert.NotEqual(_sut.Protect(Plain, Ad), _sut.Protect(Plain, Ad));
    }

    [Fact]
    public void Chiffrat_EnthaeltKeinenKlartext()
    {
        var data = _sut.Protect(Plain, Ad);

        Assert.Equal(-1, data.AsSpan().IndexOf(Plain));
        Assert.Equal(-1, data.AsSpan().IndexOf("S-1-5-21"u8));
    }

    [Fact]
    public void FalscheZusatzdaten_WirftCryptographicException()
    {
        var data = _sut.Protect(Plain, Ad);

        Assert.ThrowsAny<CryptographicException>(() => _sut.Unprotect(data, "anderer-key"u8));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(20)]
    [InlineData(-1)]
    public void ManipuliertesByte_WirftCryptographicException(int index)
    {
        var data = _sut.Protect(Plain, Ad);
        data[index < 0 ? data.Length - 1 : index] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() => _sut.Unprotect(data, Ad));
    }

    [Fact]
    public void ZuKurzeDaten_WirftCryptographicException()
    {
        Assert.ThrowsAny<CryptographicException>(() => _sut.Unprotect(new byte[10], Ad));
    }

    [Fact]
    public void AndererSchluessel_WirftCryptographicException()
    {
        var data = _sut.Protect(Plain, Ad);
        using var other = new AesGcmIdentityProtector(new byte[32]);

        Assert.ThrowsAny<CryptographicException>(() => other.Unprotect(data, Ad));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    public void SchluesselNicht32Byte_WirftArgumentException(int length)
    {
        Assert.Throws<ArgumentException>(() => new AesGcmIdentityProtector(new byte[length]));
    }
}

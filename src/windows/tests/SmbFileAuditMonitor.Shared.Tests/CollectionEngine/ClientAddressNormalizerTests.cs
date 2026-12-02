using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>Tabellentests der Client-Adress-Normalisierung (Spec 3b.4 Punkt 7).</summary>
public sealed class ClientAddressNormalizerTests
{
    [Theory]
    [InlineData("192.168.2.15", "192.168.2.15")]
    [InlineData("  192.168.2.15 ", "192.168.2.15")]
    [InlineData("127.0.0.1", "127.0.0.1")]
    [InlineData("::1", "::1")]
    [InlineData("::ffff:10.1.2.3", "10.1.2.3")]
    [InlineData("fe80::1ff:fe23:4567:890a%12", "fe80::1ff:fe23:4567:890a")]
    [InlineData("FE80::ABCD", "fe80::abcd")]
    [InlineData("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1")]
    public void Gueltige_Adressen_werden_kanonisch(string raw, string expected)
    {
        Assert.True(ClientAddressNormalizer.TryNormalize(raw, out var normalized));
        Assert.Equal(expected, normalized);
        Assert.True(normalized.Length <= ClientAddressNormalizer.MaxLength);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("-")]
    [InlineData("1")]
    [InlineData("10.1.2")]
    [InlineData("256.1.1.1")]
    [InlineData("0.0.0.0")]
    [InlineData("::")]
    [InlineData("host.example.com")]
    [InlineData("1.2.3.4; DROP TABLE")]
    [InlineData("fe80::1%")]
    public void Ungueltige_Adressen_werden_abgelehnt(string? raw)
    {
        Assert.False(ClientAddressNormalizer.TryNormalize(raw, out var normalized));
        Assert.Equal(string.Empty, normalized);
    }

    [Fact]
    public void MaxLength_ist_45()
    {
        Assert.Equal(45, ClientAddressNormalizer.MaxLength);
    }
}

using System.Security.Cryptography;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>
/// Schutz der Klaridentität im lokalen Identitätspuffer (#40). Plattformneutral hinter einem Interface,
/// damit die Erfassung auf dem Mac testbar ist; der DPAPI-Adapter für Windows folgt mit #18.
/// </summary>
public interface IIdentityProtector
{
    /// <summary>Verschlüsselt und authentisiert <paramref name="plaintext"/>; <paramref name="associatedData"/> wird mit authentisiert.</summary>
    byte[] Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData);

    /// <summary>Entschlüsselt ein Ergebnis von <see cref="Protect"/>.</summary>
    /// <exception cref="CryptographicException">Daten manipuliert, falscher Schlüssel oder falsche Zusatzdaten.</exception>
    byte[] Unprotect(ReadOnlySpan<byte> protectedData, ReadOnlySpan<byte> associatedData);
}

/// <summary>
/// AES-256-GCM mit zufälliger Nonce je Aufruf. Format: <c>Version (1) | Nonce (12) | Tag (16) | Chiffrat</c>.
/// Der Schlüssel stammt aus dem Secret-Store (Mac: <c>dotnet user-secrets</c>, Windows: DPAPI) – nie aus
/// <c>appsettings*.json</c>.
/// </summary>
public sealed class AesGcmIdentityProtector : IIdentityProtector, IDisposable
{
    private const byte Version = 0x01;
    private const int KeyBytes = 32;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const int HeaderBytes = 1 + NonceBytes + TagBytes;

    private readonly AesGcm _aes;

    /// <summary>Erzeugt den Schutz mit einem 256-Bit-Schlüssel.</summary>
    /// <exception cref="ArgumentException">Schlüssel ist nicht genau 32 Byte lang.</exception>
    public AesGcmIdentityProtector(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != KeyBytes)
            throw new ArgumentException($"Der AES-Schlüssel muss genau {KeyBytes} Byte lang sein.", nameof(key));
        _aes = new AesGcm(key, TagBytes);
    }

    /// <inheritdoc />
    public byte[] Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var result = new byte[HeaderBytes + plaintext.Length];
        result[0] = Version;
        var nonce = result.AsSpan(1, NonceBytes);
        var tag = result.AsSpan(1 + NonceBytes, TagBytes);
        RandomNumberGenerator.Fill(nonce);
        _aes.Encrypt(nonce, plaintext, result.AsSpan(HeaderBytes), tag, associatedData);
        return result;
    }

    /// <inheritdoc />
    public byte[] Unprotect(ReadOnlySpan<byte> protectedData, ReadOnlySpan<byte> associatedData)
    {
        if (protectedData.Length < HeaderBytes)
            throw new CryptographicException("Geschützte Identität ist zu kurz.");
        if (protectedData[0] != Version)
            throw new CryptographicException("Unbekannte Version der geschützten Identität.");

        var plaintext = new byte[protectedData.Length - HeaderBytes];
        _aes.Decrypt(
            protectedData.Slice(1, NonceBytes),
            protectedData[HeaderBytes..],
            protectedData.Slice(1 + NonceBytes, TagBytes),
            plaintext,
            associatedData);
        return plaintext;
    }

    /// <inheritdoc />
    public void Dispose() => _aes.Dispose();
}

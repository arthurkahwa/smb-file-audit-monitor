using System.Security.Cryptography;
using System.Text;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>
/// Erzeugt den Pseudonymschlüssel <c>DataSubject.SubjectKey</c> aus einer SID (Spec 10.1).
/// </summary>
public interface ISubjectKeyHasher
{
    /// <summary>HMAC-SHA256 der SID, hex, klein.</summary>
    string ComputeKey(string sid);
}

/// <summary>
/// HMAC mit einem Schlüssel aus dem Secret-Store, damit das Pseudonym aus einer DB-Kopie allein
/// nicht rückrechenbar ist.
/// </summary>
public sealed class SubjectKeyHasher : ISubjectKeyHasher
{
    private const int MinKeyBytes = 32;
    private readonly byte[] _key;

    /// <summary>Erzeugt den Hasher.</summary>
    /// <exception cref="ArgumentException">Schlüssel kürzer als 32 Byte.</exception>
    public SubjectKeyHasher(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length < MinKeyBytes)
            throw new ArgumentException($"HMAC-Schlüssel muss mindestens {MinKeyBytes} Byte lang sein.", nameof(key));
        _key = (byte[])key.Clone();
    }

    /// <inheritdoc />
    public string ComputeKey(string sid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sid);
        return Convert.ToHexStringLower(HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(sid.ToUpperInvariant())));
    }
}

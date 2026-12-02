using System.Security.Cryptography;

namespace SmbFileAuditMonitor.Shared.Secrets;

/// <summary>Schutzbereich eines Geheimnisses; wird im geschützten Payload mitgeführt.</summary>
public enum SecretScope : byte
{
    /// <summary>Nur das Dienstkonto (DPAPI <c>CurrentUser</c>).</summary>
    CurrentUser = 1,
    /// <summary>Jeder lokale Benutzer mit Dateizugriff (DPAPI <c>LocalMachine</c>) – nur als ausdrückliche Ausnahme.</summary>
    LocalMachine = 2,
}

/// <summary>
/// Header im <b>geschützten</b> Payload: Magic, Version, Bereich. Verhindert, dass ein für einen schwächeren Bereich
/// geschützter Blob (Herabstufung) oder ein Blob ohne Header als gültig akzeptiert wird, unabhängig vom Protector.
/// </summary>
public static class SecretBlobHeader
{
    private const byte Version = 1;
    private static readonly byte[] Magic = "SFSB"u8.ToArray();

    /// <summary>Länge des Headers in Byte.</summary>
    public static int Length => Magic.Length + 2;

    /// <summary>Stellt dem Geheimnis den Header voran.</summary>
    public static byte[] Wrap(byte[] secret, SecretScope scope)
    {
        var payload = new byte[Length + secret.Length];
        Magic.CopyTo(payload, 0);
        payload[Magic.Length] = Version;
        payload[Magic.Length + 1] = (byte)scope;
        secret.CopyTo(payload, Length);
        return payload;
    }

    /// <summary>Prüft den Header und liefert das Geheimnis.</summary>
    /// <exception cref="CryptographicException">Header fehlt/ist verändert, Version unbekannt, Bereich abweichend oder Nutzdaten leer.</exception>
    public static byte[] Unwrap(byte[] payload, SecretScope required)
    {
        if (payload.Length <= Length || !payload.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new CryptographicException("Secret-Blob hat keinen gültigen Header.");
        if (payload[Magic.Length] != Version)
            throw new CryptographicException($"Secret-Blob hat unbekannte Version {payload[Magic.Length]}.");

        var actual = (SecretScope)payload[Magic.Length + 1];
        if (actual != required)
            throw new CryptographicException($"Secret-Blob ist für den Bereich {actual} geschützt, erwartet wird {required} (Herabstufung abgelehnt).");
        return payload[Length..];
    }
}

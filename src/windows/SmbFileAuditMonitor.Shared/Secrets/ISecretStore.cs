namespace SmbFileAuditMonitor.Shared.Secrets;

/// <summary>
/// Ablage für Geheimnisse (HMAC-Schlüssel der Pseudonymisierung, Verbindungsdaten, API-Schlüssel; Spec 0.5, 9.1).
/// Unter Windows DPAPI-geschützt (maschinengebunden), auf dem Mac über <c>dotnet user-secrets</c>.
/// Nie in <c>appsettings*.json</c>.
/// </summary>
/// <remarks>Namen: 1–64 Zeichen aus <c>A–Z a–z 0–9 . _ -</c>, nicht mit Punkt beginnend, ohne Beachtung der Groß-/Kleinschreibung.</remarks>
public interface ISecretStore
{
    /// <summary>Liest ein Geheimnis; <c>null</c>, wenn es nicht existiert.</summary>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Blob beschädigt oder für einen anderen Namen/Rechner geschützt.</exception>
    byte[]? Get(string name);

    /// <summary>Schreibt oder ersetzt ein Geheimnis.</summary>
    void Set(string name, byte[] value);

    /// <summary>Entfernt ein Geheimnis; <c>false</c>, wenn es nicht existierte.</summary>
    bool Remove(string name);
}

/// <summary>
/// Stellt sicher, dass das Secret-Verzeichnis existiert und nur für berechtigte Konten zugänglich ist;
/// verweigert andernfalls mit <see cref="InvalidOperationException"/>. Unter Windows über eine geschützte DACL.
/// </summary>
public interface ISecretDirectoryGuard
{
    /// <summary>Legt das Verzeichnis geschützt an oder prüft ein vorhandenes.</summary>
    /// <exception cref="InvalidOperationException">Verzeichnis ist nicht ausreichend geschützt.</exception>
    void EnsureSecure(string directory);
}

/// <summary>
/// Schutz eines Blobs, gebunden an zusätzliche Entropie (unter Windows <c>ProtectedData</c>/DPAPI).
/// </summary>
public interface IBlobProtector
{
    /// <summary>Schützt <paramref name="plaintext"/>.</summary>
    byte[] Protect(byte[] plaintext, byte[] entropy);

    /// <summary>Hebt den Schutz auf.</summary>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Blob ungültig oder Entropie falsch.</exception>
    byte[] Unprotect(byte[] blob, byte[] entropy);
}

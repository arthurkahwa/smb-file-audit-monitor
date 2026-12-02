namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Expandiert 8.3-Kurznamen zu langen Pfaden (unter Windows via <c>GetLongPathName</c>).
/// </summary>
public interface ILongPathResolver
{
    /// <summary>Liefert den Pfad mit expandierten Kurznamen; unbekannte Pfade unverändert.</summary>
    string Expand(string path);
}

/// <summary>
/// Plattformneutrale Standardimplementierung ohne Expansion.
/// </summary>
public sealed class IdentityLongPathResolver : ILongPathResolver
{
    /// <inheritdoc />
    public string Expand(string path) => path;
}

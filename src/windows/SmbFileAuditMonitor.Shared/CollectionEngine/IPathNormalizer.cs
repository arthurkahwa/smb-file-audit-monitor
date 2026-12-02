namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Bildet die drei Pfadformen (UNC, lokal, Security-Log-ObjectName) auf einen Schlüssel ab (Spec 3b.1).
/// </summary>
public interface IPathNormalizer
{
    /// <summary>Kanonischer Vergleichsschlüssel; nur für Vergleiche, nicht zur Anzeige.</summary>
    /// <exception cref="ArgumentException">Der Pfad ist leer.</exception>
    string Canonical(string raw);

    /// <summary>Bildet einen UNC-Pfad über die Freigabezuordnung auf den lokalen Pfad ab.</summary>
    bool TryResolveLocalPath(string uncPath, out string localPath);
}

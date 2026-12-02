namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Dateisystem-Rückfall für <c>RecentPaths</c>, nur bei Cache-Fehltreffer genutzt (Spec 3b.3).
/// </summary>
public interface IPathExistence
{
    /// <summary>Ob Datei oder Ordner aktuell existiert.</summary>
    bool Exists(string path);

    /// <summary>Ob der Pfad aktuell ein Ordner ist (#50: Änderungszeit-Meldungen auf Ordnern); ohne Angabe nie.</summary>
    bool IsDirectory(string path) => false;
}

/// <summary>Standardimplementierung über das lokale Dateisystem.</summary>
public sealed class FileSystemPathExistence : IPathExistence
{
    /// <inheritdoc />
    public bool Exists(string path) => File.Exists(path) || Directory.Exists(path);

    /// <inheritdoc />
    public bool IsDirectory(string path) => Directory.Exists(path);
}

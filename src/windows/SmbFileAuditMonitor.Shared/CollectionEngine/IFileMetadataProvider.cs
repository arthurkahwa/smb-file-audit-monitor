namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Liefert Dateimetadaten für die Move-Erkennung (Spec 3b.10). Unter Windows ein Adapter über
/// <c>FileInfo</c> (#18); in Tests ein Fake. Darf nie werfen.
/// </summary>
public interface IFileMetadataProvider
{
    /// <summary>Größe in Byte; <c>false</c>, wenn die Datei nicht (mehr) existiert oder nicht lesbar ist.</summary>
    bool TryGetSize(string canonicalPath, out long size);
}

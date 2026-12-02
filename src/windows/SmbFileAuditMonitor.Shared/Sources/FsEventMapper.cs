using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Sources;

/// <summary>
/// Bildet die Argumente eines <c>FileSystemWatcher</c>-Callbacks auf <see cref="RawFsEvent"/> ab.
/// Plattformneutral, damit der Windows-Adapter nur noch verdrahtet (Spec 0.5: Tests nie mit echtem Watcher).
/// </summary>
public static class FsEventMapper
{
    /// <summary>Erzeugt das Rohereignis.</summary>
    /// <param name="changeType">Genau eine Änderungsart.</param>
    /// <param name="fullPath">Betroffener Pfad (bei Umbenennung der neue).</param>
    /// <param name="oldFullPath">Nur bei Umbenennung: der alte Pfad.</param>
    /// <param name="timestampUtc">Empfangszeitpunkt (UTC).</param>
    /// <exception cref="ArgumentOutOfRangeException">Keine oder mehrere Änderungsarten.</exception>
    /// <exception cref="ArgumentException">Pfad leer, Zeitstempel nicht UTC oder Umbenennung ohne alten Pfad.</exception>
    public static RawFsEvent Map(WatcherChangeTypes changeType, string fullPath, string? oldFullPath, DateTime timestampUtc)
    {
        ArgumentException.ThrowIfNullOrEmpty(fullPath);
        if (timestampUtc.Kind != DateTimeKind.Utc)
            throw new ArgumentException("Zeitstempel muss UTC sein.", nameof(timestampUtc));

        var kind = changeType switch
        {
            WatcherChangeTypes.Created => FsChangeKind.Created,
            WatcherChangeTypes.Changed => FsChangeKind.Changed,
            WatcherChangeTypes.Deleted => FsChangeKind.Deleted,
            WatcherChangeTypes.Renamed => FsChangeKind.Renamed,
            _ => throw new ArgumentOutOfRangeException(nameof(changeType), changeType, "Genau eine Änderungsart erwartet."),
        };

        if (kind == FsChangeKind.Renamed)
        {
            if (string.IsNullOrEmpty(oldFullPath))
                throw new ArgumentException("Umbenennung ohne alten Pfad.", nameof(oldFullPath));
            return new RawFsEvent(fullPath, kind, timestampUtc, oldFullPath);
        }
        return new RawFsEvent(fullPath, kind, timestampUtc);
    }
}

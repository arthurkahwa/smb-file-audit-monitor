namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>Eintrag (Datei oder Ordner) einer Verzeichnisauflistung.</summary>
/// <param name="Path">Vollständiger lokaler Pfad.</param>
/// <param name="LastWriteUtc">Letzter Schreibzeitpunkt (UTC).</param>
/// <param name="Length">Größe in Byte (0 bei Ordnern).</param>
/// <param name="IsDirectory">Ob der Eintrag ein Ordner ist.</param>
/// <param name="IsReparsePoint">Symbolische Verknüpfung bzw. Junction; wird nie betreten und nie gehasht.</param>
public sealed record ScannedEntry(
    string Path, DateTime LastWriteUtc, long Length = 0, bool IsDirectory = false, bool IsReparsePoint = false);

/// <summary>Ergebnis einer Auflistung: gefundene Einträge und Verzeichnisse, die nicht aufgelistet werden konnten.</summary>
/// <param name="Entries">Gefundene Dateien und Ordner.</param>
/// <param name="FailedDirectories">Verzeichnisse unterhalb der Wurzel, deren Inhalt nicht lesbar war (Zugriff
/// verweigert, E/A-Fehler, zwischenzeitlich entfernt). Für alles darunter ist keine Aussage über Existenz möglich.</param>
public sealed record DirectoryScanResult(IReadOnlyList<ScannedEntry> Entries, IReadOnlyList<string> FailedDirectories);

/// <summary>Listet einen Verzeichnisbaum auf; Basis des Rescans nach FSW-Überlauf (Spec 3b.7).</summary>
public interface IDirectoryScanner
{
    /// <summary>
    /// Listet alle Dateien und Ordner unterhalb von <paramref name="rootPath"/> auf. Fehler an Unterverzeichnissen
    /// werden in <see cref="DirectoryScanResult.FailedDirectories"/> gemeldet, nie verschluckt.
    /// </summary>
    /// <exception cref="DirectoryNotFoundException">Die Wurzel existiert nicht (mehr).</exception>
    /// <exception cref="IOException">Die Wurzel selbst ist nicht auflistbar (ebenso <see cref="UnauthorizedAccessException"/>).</exception>
    DirectoryScanResult Scan(string rootPath, CancellationToken ct);
}

/// <summary>
/// Auflistung über das lokale Dateisystem mit eigener Verzeichnisdurchquerung. Unlesbare Unterverzeichnisse werden
/// aufgezeichnet; ist die Wurzel nicht auflistbar, wird die Ausnahme weitergereicht. Symbolische Verknüpfungen und
/// Junctions werden als Eintrag geführt, aber nicht betreten (keine Zyklen).
/// </summary>
public sealed class FileSystemDirectoryScanner : IDirectoryScanner
{
    /// <inheritdoc />
    public DirectoryScanResult Scan(string rootPath, CancellationToken ct)
    {
        var entries = new List<ScannedEntry>();
        var failed = new List<string>();
        var pending = new Stack<string>();
        pending.Push(rootPath);

        while (pending.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var directory = pending.Pop();
            var isRoot = directory == rootPath;
            try
            {
                foreach (var entry in new DirectoryInfo(directory).EnumerateFileSystemInfos())
                {
                    ct.ThrowIfCancellationRequested();
                    var attributes = entry.Attributes;
                    var isDirectory = attributes.HasFlag(FileAttributes.Directory);
                    var isReparsePoint = attributes.HasFlag(FileAttributes.ReparsePoint);
                    var length = !isDirectory && entry is FileInfo file ? file.Length : 0;
                    entries.Add(new ScannedEntry(entry.FullName, entry.LastWriteTimeUtc, length, isDirectory, isReparsePoint));
                    if (isDirectory && !isReparsePoint)
                        pending.Push(entry.FullName);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (isRoot)
                    throw;
                failed.Add(directory);
            }
        }

        return new DirectoryScanResult(entries, failed);
    }
}

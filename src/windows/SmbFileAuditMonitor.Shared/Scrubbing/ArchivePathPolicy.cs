using System.Globalization;
using System.Text.RegularExpressions;

namespace SmbFileAuditMonitor.Shared.Scrubbing;

/// <summary>
/// Regeln für das Archivverzeichnis der gesicherten Security-Logs: nur lokaler absoluter Laufwerkspfad, keine
/// UNC-/Geräte-/Erweiterungspfade, keine Pfadsprünge, keine Zeichen mit Bedeutung für Shell oder Dateisystem.
/// Der Dateiname entsteht ausschließlich aus Zeit und RecordId (keine Nutzereingabe, keine Identität).
/// </summary>
public static partial class ArchivePathPolicy
{
    // Ein Segment: Buchstaben, Ziffern, _ und -, innen auch Punkt und Leerzeichen; nie "." oder ".." (beginnt mit Zeichen)
    [GeneratedRegex(@"^[A-Za-z0-9_\-](?:[A-Za-z0-9_\-. ]{0,98}[A-Za-z0-9_\-])?\z", RegexOptions.CultureInvariant)]
    private static partial Regex SegmentPattern();

    [GeneratedRegex(@"^[A-Za-z]:\\", RegexOptions.CultureInvariant)]
    private static partial Regex DrivePattern();

    [GeneratedRegex(@"^Security-\d{8}T\d{6}Z-bis-\d{1,19}(-rest)?\.evtx\z", RegexOptions.CultureInvariant)]
    private static partial Regex ScrubberFilePattern();

    /// <summary>Ob der reine Dateiname vom Scrubber stammt (Export, bei <paramref name="allowRest"/> auch Restdatei).</summary>
    public static bool IsScrubberFileName(string? name, bool allowRest = true) =>
        name is not null && ScrubberFilePattern().IsMatch(name) && (allowRest || !name.EndsWith("-rest.evtx", StringComparison.Ordinal));

    /// <summary>Wählt aus (Name, letzte Änderung UTC) die Scrubber-Dateien, die vor dem Schnittpunkt liegen; alle anderen bleiben.</summary>
    public static IReadOnlyList<string> SelectExpired(IEnumerable<(string Name, DateTime LastWriteUtc)> files, DateTime cutoffUtc)
    {
        ArgumentNullException.ThrowIfNull(files);
        return [.. files.Where(f => IsScrubberFileName(f.Name) && f.LastWriteUtc < cutoffUtc).Select(f => f.Name)];
    }

    /// <summary>Ob das Verzeichnis den Regeln entspricht.</summary>
    public static bool IsValidDirectory(string? directory)
    {
        if (string.IsNullOrWhiteSpace(directory) || directory.Length > 200 || !DrivePattern().IsMatch(directory))
            return false;
        var rest = directory[3..].TrimEnd('\\');
        return rest.Length == 0 || rest.Split('\\').All(s => SegmentPattern().IsMatch(s));
    }

    /// <summary>Vollständiger Archivdateipfad; wirft bei ungültigem Verzeichnis.</summary>
    public static string BuildFilePath(string directory, DateTime nowUtc, long throughRecordId, bool rest = false)
    {
        if (!IsValidDirectory(directory))
            throw new ArgumentException("Archivverzeichnis ungültig.", nameof(directory));
        var stamp = nowUtc.ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        return directory.TrimEnd('\\') + "\\" + string.Create(CultureInfo.InvariantCulture, $"Security-{stamp}-bis-{throughRecordId}{(rest ? "-rest" : string.Empty)}.evtx");
    }
}

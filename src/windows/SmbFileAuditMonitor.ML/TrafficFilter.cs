namespace SmbFileAuditMonitor.ML;

/// <summary>
/// Erkennt ausgenommenen Verkehr (Test-/Generatorordner) anhand <see cref="MlSettings.ExcludedPathSegments"/>:
/// Treffer, wenn ein Verzeichnissegment des Pfads (ohne Groß-/Kleinschreibung) ganz einem Eintrag entspricht.
/// </summary>
internal sealed class TrafficFilter
{
    private readonly HashSet<string> _segments;

    public TrafficFilter(MlSettings settings) =>
        _segments = new HashSet<string>(
            settings.ExcludedPathSegments.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()),
            StringComparer.OrdinalIgnoreCase);

    /// <summary>Keine Ausnahme konfiguriert.</summary>
    public bool IsEmpty => _segments.Count == 0;

    /// <summary>Gehört das Ereignis zum ausgenommenen Verkehr (Dateiname zählt nicht als Verzeichnissegment)?</summary>
    public bool IsExcluded(AuditActivity activity)
    {
        if (IsEmpty)
            return false;
        var parts = activity.FilePath.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        return parts.Take(Math.Max(0, parts.Length - 1)).Any(_segments.Contains)
            // Der Ordner selbst (Pfad endet auf das Segment) gehört ebenfalls dazu
            || (parts.Length > 0 && _segments.Contains(parts[^1]));
    }
}

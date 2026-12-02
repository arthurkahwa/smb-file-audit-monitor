namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Plattformneutraler Teil der 8.3-Kurznamen-Expansion (Spec 3b.1). Der eigentliche Systemaufruf
/// (<c>GetLongPathNameW</c>) wird als Funktion übergeben, damit die Logik auf dem Mac testbar bleibt.
/// </summary>
public static class LongPathExpansion
{
    private const string ExtendedPrefix = @"\\?\";
    private const string ExtendedUncPrefix = @"\\?\UNC\";

    /// <summary>
    /// Expandiert Kurznamen. Existiert das Blatt nicht mehr (z. B. nach dem Löschen), wird der längste noch
    /// auflösbare Elternpfad expandiert und der Rest unverändert angehängt.
    /// </summary>
    /// <param name="path">Lokaler Pfad, ggf. mit <c>\\?\</c>-Präfix.</param>
    /// <param name="nativeLongName">Liefert den langen Pfad oder <c>null</c>, wenn er nicht auflösbar ist.</param>
    /// <returns>Expandierter Pfad; nicht auflösbare Pfade unverändert.</returns>
    /// <exception cref="ArgumentException">Der Pfad ist leer.</exception>
    public static string Expand(string path, Func<string, string?> nativeLongName)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(nativeLongName);

        if (!ContainsShortNameCandidate(path))
            return path;

        var prefix = path;
        var suffix = string.Empty;
        while (ContainsShortNameCandidate(prefix))
        {
            var expanded = nativeLongName(prefix);
            if (!string.IsNullOrEmpty(expanded))
                return expanded.TrimEnd('\\') + suffix;

            var cut = prefix.LastIndexOf('\\');
            if (cut <= 0)
                break;
            suffix = prefix[cut..] + suffix;
            prefix = prefix[..cut];
        }
        return path;
    }

    /// <summary>Ergänzt das <c>\\?\</c>-Präfix, damit Win32-APIs Pfade über 260 Zeichen akzeptieren.</summary>
    public static string ToExtended(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (path.StartsWith(ExtendedPrefix, StringComparison.Ordinal))
            return path;
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
            return ExtendedUncPrefix + path[2..];
        return ExtendedPrefix + path;
    }

    /// <summary>Entfernt ein <c>\\?\</c>- bzw. <c>\\?\UNC\</c>-Präfix.</summary>
    public static string FromExtended(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (path.StartsWith(ExtendedUncPrefix, StringComparison.OrdinalIgnoreCase))
            return @"\\" + path[ExtendedUncPrefix.Length..];
        if (path.StartsWith(ExtendedPrefix, StringComparison.Ordinal))
            return path[ExtendedPrefix.Length..];
        return path;
    }

    // 8.3-Kurznamen enthalten immer eine Tilde (NAME~1.EXT); ohne Tilde ist kein Systemaufruf nötig.
    private static bool ContainsShortNameCandidate(string path) => path.Contains('~', StringComparison.Ordinal);
}

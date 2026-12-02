namespace SmbFileAuditMonitor.Shared.Shares;

/// <summary>Zerlegt UNC-Pfade (<c>\\server\share\...</c>) für die Freigabeauflösung.</summary>
public static class UncPath
{
    /// <summary>Liest Server- und Freigabenamen; <c>false</c> für lokale, erweiterte (<c>\\?\</c>) oder unvollständige Pfade.</summary>
    public static bool TryParse(string uncPath, out string server, out string share)
    {
        server = share = string.Empty;
        if (string.IsNullOrEmpty(uncPath)
            || !uncPath.StartsWith(@"\\", StringComparison.Ordinal)
            || uncPath.StartsWith(@"\\?\", StringComparison.Ordinal)
            || uncPath.StartsWith(@"\\.\", StringComparison.Ordinal))
            return false;

        var parts = uncPath[2..].Split('\\', 3);
        if (parts.Length < 2 || parts[0].Length == 0 || parts[1].Length == 0)
            return false;

        server = parts[0];
        share = parts[1];
        return true;
    }
}

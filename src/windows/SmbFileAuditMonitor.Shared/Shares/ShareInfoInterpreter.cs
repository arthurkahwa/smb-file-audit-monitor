namespace SmbFileAuditMonitor.Shared.Shares;

/// <summary>
/// Wertet die Antwort von <c>NetShareGetInfo</c> (Level 2) aus. Plattformneutral, damit der P/Invoke-Adapter
/// nur noch Speicher liest und die Entscheidungslogik auf dem Mac getestet wird.
/// </summary>
public static class ShareInfoInterpreter
{
    private const uint NerrSuccess = 0;
    private const uint ErrorAccessDenied = 5;
    private const uint NerrNetNameNotFound = 2310;
    private const uint StypeMask = 0x000000FF;
    private const uint StypeDiskTree = 0;

    /// <summary>Bildet Status, <c>shi2_type</c> und <c>shi2_path</c> auf ein <see cref="ShareResolution"/> ab.</summary>
    /// <param name="shareName">Angefragter Freigabename (für die Fehlermeldung).</param>
    /// <param name="status">Rückgabewert von <c>NetShareGetInfo</c>.</param>
    /// <param name="shareType">Feld <c>shi2_type</c>; Sonder- und Temporär-Bits werden ignoriert.</param>
    /// <param name="path">Feld <c>shi2_path</c>.</param>
    public static ShareResolution Interpret(string shareName, uint status, uint shareType, string? path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shareName);

        if (status != NerrSuccess)
        {
            var reason = status switch
            {
                NerrNetNameNotFound => "nicht gefunden",
                ErrorAccessDenied => "Zugriff verweigert (Dienstkonto benötigt lokale Administratorrechte)",
                _ => FormattableString.Invariant($"NetShareGetInfo-Fehler {status}"),
            };
            return ShareResolution.Unresolved($"Freigabe „{shareName}“: {reason}.");
        }

        if ((shareType & StypeMask) != StypeDiskTree)
            return ShareResolution.Unresolved($"Freigabe „{shareName}“ ist keine Dateifreigabe (Typ 0x{shareType:X8}).");

        if (string.IsNullOrWhiteSpace(path))
            return ShareResolution.Unresolved($"Freigabe „{shareName}“ hat keinen lokalen Pfad gemeldet.");

        return ShareResolution.Resolved(TrimTrailingSeparator(path.Trim()));
    }

    // „C:\Shares\x\“ → „C:\Shares\x“, Laufwerkswurzel „D:\“ bleibt.
    private static string TrimTrailingSeparator(string path)
    {
        var trimmed = path.TrimEnd('\\');
        return trimmed.Length == 2 && trimmed[1] == ':' ? trimmed + "\\" : trimmed;
    }
}

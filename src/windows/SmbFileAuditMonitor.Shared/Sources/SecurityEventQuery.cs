namespace SmbFileAuditMonitor.Shared.Sources;

/// <summary>Abfrage für das <c>EventLogWatcher</c>-Abonnement auf das lokale Security-Log (Spec Component 3, 3b.7).</summary>
public static class SecurityEventQuery
{
    /// <summary>Name des Windows-Protokolls.</summary>
    public const string LogName = "Security";

    /// <summary>Dateisystem-Ereignisse: Handle angefordert, Objekt gelöscht, Zugriff, Berechtigung geändert.</summary>
    public static IReadOnlyList<int> FileSystemEventIds { get; } = [4656, 4660, 4663, 4670];

    /// <summary>Detaillierte Dateifreigabe-Prüfung (Client-IP-Anreicherung, Spec 3b.4 Punkt 7).</summary>
    public const int ShareAccessEventId = 5145;

    /// <summary>Erzeugt den XPath-Filter.</summary>
    /// <param name="includeShareAccess">Ob zusätzlich 5145 abonniert wird.</param>
    public static string Build(bool includeShareAccess)
    {
        var ids = includeShareAccess ? [.. FileSystemEventIds, ShareAccessEventId] : FileSystemEventIds;
        return "*[System[(" + string.Join(" or ", ids.Select(id => FormattableString.Invariant($"EventID={id}"))) + ")]]";
    }

    /// <summary>
    /// XPath-Filter für das Nachspielen (Spec 3b.6): Dateisystem-Ereignisse mit
    /// <paramref name="afterRecordId"/> &lt; RecordId &lt;= <paramref name="upToRecordId"/>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Ungültiger Bereich.</exception>
    public static string BuildBackfill(long afterRecordId, long upToRecordId)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(afterRecordId, 0);
        ArgumentOutOfRangeException.ThrowIfLessThan(upToRecordId, afterRecordId);
        var ids = string.Join(" or ", FileSystemEventIds.Select(id => FormattableString.Invariant($"EventID={id}")));
        return FormattableString.Invariant($"*[System[({ids}) and EventRecordID>{afterRecordId} and EventRecordID<={upToRecordId}]]");
    }

    /// <summary>XPath-Filter für alle Einträge mit RecordId von <paramref name="fromRecordId"/> bis <paramref name="toRecordId"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Ungültiger Bereich.</exception>
    public static string BuildRecordRange(long fromRecordId, long toRecordId)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(fromRecordId, 0);
        ArgumentOutOfRangeException.ThrowIfLessThan(toRecordId, fromRecordId);
        return FormattableString.Invariant($"*[System[(EventRecordID>={fromRecordId} and EventRecordID<={toRecordId})]]");
    }

    /// <summary>
    /// XPath-Filter für die Dateisystem-Ereignisse mit RecordId von <paramref name="fromRecordId"/> bis
    /// <paramref name="toRecordId"/> (inklusive); Grundlage von <see cref="CountingFileSystemRecordCounter"/>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Ungültiger Bereich.</exception>
    public static string BuildFileSystemRecordRange(long fromRecordId, long toRecordId)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(fromRecordId, 0);
        ArgumentOutOfRangeException.ThrowIfLessThan(toRecordId, fromRecordId);
        var ids = string.Join(" or ", FileSystemEventIds.Select(id => FormattableString.Invariant($"EventID={id}")));
        return FormattableString.Invariant($"*[System[({ids}) and EventRecordID>={fromRecordId} and EventRecordID<={toRecordId}]]");
    }
}

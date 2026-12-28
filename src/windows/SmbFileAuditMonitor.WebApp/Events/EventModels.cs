namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>
/// Ledger-Zeile für Web und iPad. Das Ledger enthält ausschließlich das Pseudonym <see cref="SubjectId"/>;
/// <see cref="SubjectName"/> wird erst beim Lesen aus <c>DataSubjects</c> aufgelöst (Nutzerentscheidung 2026-12-04, Issue #85)
/// und nur an berechtigte Rollen (Admin/Auditor) ausgeliefert. Geschredderte oder unbekannte Subjekte tragen den Platzhalter
/// „gelöschte Identität“. SID und Client-IP gehören nie in diese Projektion.
/// <see cref="Id"/> ist die monoton steigende Ledger-Id und zugleich die Sequenz für Gap-Replay.
/// </summary>
public sealed record EventDto(
    long Id,
    DateTimeOffset Timestamp,
    string Action,
    string FilePath,
    bool PathTruncated,
    string? OldFilePath,
    int ServerId,
    string ServerName,
    int ShareId,
    string ShareName,
    string AttributionState,
    double CorrelationConfidence,
    long SubjectId,
    string? RiskLevel,
    double? AnomalyScore,
    bool? IsSuspicious,
    string? SubjectName = null);

/// <summary>Eintrag der Subjekt-Filterauswahl (Pseudonym und Anzeigename).</summary>
public sealed record SubjectLookupItem(long Id, string Name);

/// <summary>Validierter Filter einer Seitenabfrage. Zeiten sind UTC, <see cref="BeforeId"/> ist der Keyset-Cursor.</summary>
public sealed record EventFilter(
    int? ServerId,
    int? ShareId,
    string? Action,
    string? AttributionState,
    DateTime? FromUtc,
    DateTime? ToUtc,
    long? SubjectId,
    long? BeforeId,
    int PageSize);

/// <summary>Eine Seite, absteigend nach Id; <see cref="NextCursor"/> ist der <c>before</c>-Wert der nächsten Seite oder <c>null</c> am Ende.</summary>
public sealed record EventPage(IReadOnlyList<EventDto> Items, long? NextCursor);

/// <summary>Eintrag einer Auswahlliste.</summary>
public sealed record LookupItem(int Id, string Name);

/// <summary>Freigabe in der Auswahlliste, mit zugehörigem Server.</summary>
public sealed record ShareLookupItem(int Id, string Name, int ServerId);

/// <summary>Auswahllisten für die Filter der Seite.</summary>
public sealed record EventLookups(IReadOnlyList<LookupItem> Servers, IReadOnlyList<ShareLookupItem> Shares);

/// <summary>Ergebnisarten der Nachlieferung (Text, damit der JSON-Vertrag für JS und Swift stabil bleibt).</summary>
public static class ReplayStatus
{
    /// <summary>Verpasste Zeilen liegen vollständig in <see cref="ReplayResult.Events"/>.</summary>
    public const string Replayed = "replayed";

    /// <summary>Zu viele verpasst oder keine Position bekannt: Client lädt über REST neu.</summary>
    public const string RefetchRequired = "refetch";
}

/// <summary>Antwort von <c>AuditHub.Resume</c>.</summary>
public sealed record ReplayResult(string Status, IReadOnlyList<EventDto> Events, long LatestId);

/// <summary>Anzeigeparameter des Ereignisprotokolls: Anomalie-Schwellwert als Bezugslinie (Spec 4b).</summary>
public sealed record EventDisplayDto(double AnomalyScoreThreshold);

/// <summary>Reichert Ereigniszeilen um den aufgelösten Klarnamen an (eine Batch-Abfrage je Aufruf).</summary>
public static class EventNames
{
    /// <summary>Setzt <see cref="EventDto.SubjectName"/> für alle Zeilen.</summary>
    public static async Task<IReadOnlyList<EventDto>> WithNamesAsync(
        this IReadOnlyList<EventDto> rows, Privacy.ISubjectNameLookup lookup, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(lookup);
        if (rows.Count == 0)
        {
            return rows;
        }

        var names = await lookup.GetAsync(rows.Select(r => r.SubjectId), ct).ConfigureAwait(false);
        return rows.Select(r => r with { SubjectName = names[r.SubjectId] }).ToList();
    }
}

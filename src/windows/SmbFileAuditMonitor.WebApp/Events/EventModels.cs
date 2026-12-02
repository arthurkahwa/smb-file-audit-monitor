namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>
/// Ledger-Zeile für Web und iPad. Enthält ausschließlich das Pseudonym <see cref="SubjectId"/>:
/// Klaridentität (Benutzername, SID, Anzeigename) und Client-IP gehören nie in diese Projektion
/// (Auflösung ist ein eigenes SecurityAuditor-Feature, Issue #29).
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
    bool? IsSuspicious);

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

using System.Text.Json;

namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>Herkunft eines Ereignisses: Dateiserver und überwachte Freigabe.</summary>
public sealed record EventOrigin(string MachineName, int MonitoredServerId, int MonitoredShareId);

/// <summary>
/// Pseudonymisierter Datensatz für Spool und Dead-Letter. Enthält nie Benutzername oder SID – nur den
/// HMAC-<see cref="SubjectKey"/> (Spec 10.9). Erst der Drain löst ihn in eine <c>SubjectId</c> auf (#40),
/// damit die Erfassung ohne SQL-Zugriff auskommt.
/// </summary>
/// <param name="SubjectKey">Pseudonymschlüssel aus <c>DataSubjects.SubjectKey</c> (bzw. „UNKNOWN“).</param>
/// <param name="CorrelationAmbiguity">JSON-Array der Kandidaten-<c>SubjectKey</c>s bei <c>Ambiguous</c>, sonst <c>null</c>.</param>
public sealed record PendingAuditEvent(
    string EventKey,
    string MachineName,
    int MonitoredServerId,
    int MonitoredShareId,
    string FilePath,
    bool PathTruncated,
    string? OldFilePath,
    string Action,
    string SubjectKey,
    DateTime Timestamp,
    string AttributionState,
    double CorrelationConfidence,
    string? CorrelationAmbiguity,
    string? ClientIpAddress)
{
    /// <summary>Alle referenzierten Pseudonymschlüssel (Subjekt und Mehrdeutigkeitskandidaten).</summary>
    public IEnumerable<string> SubjectKeys() => CorrelationAmbiguity is null
        ? [SubjectKey]
        : [SubjectKey, .. JsonSerializer.Deserialize<string[]>(CorrelationAmbiguity) ?? []];

    /// <summary>Erzeugt den Ledger-Datensatz, sofern alle Schlüssel aufgelöst sind.</summary>
    public bool TryToLedger(IReadOnlyDictionary<string, long> subjectIds, out LedgerAuditEvent ledger)
    {
        ArgumentNullException.ThrowIfNull(subjectIds);
        ledger = null!;
        var ids = new List<long>();
        foreach (var key in SubjectKeys())
        {
            if (!subjectIds.TryGetValue(key, out var id))
                return false;
            ids.Add(id);
        }

        ledger = new LedgerAuditEvent(EventKey, MachineName, MonitoredServerId, MonitoredShareId, FilePath,
            PathTruncated, OldFilePath, Action, ids[0], Timestamp, AttributionState, CorrelationConfidence,
            CorrelationAmbiguity is null ? null : JsonSerializer.Serialize(ids[1..]), ClientIpAddress);
        return true;
    }
}

/// <summary>
/// Ledger-fertiger Datensatz für den SQL-Insert (Spalten von <c>FileAuditEvents</c>) mit aufgelöster
/// <see cref="SubjectId"/>; entsteht erst im Drain.
/// </summary>
/// <param name="CorrelationAmbiguity">JSON-Array der Kandidaten-<c>SubjectId</c>s bei <c>Ambiguous</c>, sonst <c>null</c>.</param>
public sealed record LedgerAuditEvent(
    string EventKey,
    string MachineName,
    int MonitoredServerId,
    int MonitoredShareId,
    string FilePath,
    bool PathTruncated,
    string? OldFilePath,
    string Action,
    long SubjectId,
    DateTime Timestamp,
    string AttributionState,
    double CorrelationConfidence,
    string? CorrelationAmbiguity,
    string? ClientIpAddress);

using System.Text.Json;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Überführt ein <see cref="CorrelatedEvent"/> in einen identitätsfreien <see cref="PendingAuditEvent"/>.
/// Ab hier existiert keine Klaridentität mehr in der Pipeline (Spool, Dead-Letter, Ledger); sie liegt nur
/// noch verschlüsselt im Identitätspuffer. Kein SQL-Zugriff (#40).
/// </summary>
public sealed class AuditEventPseudonymizer(ISubjectPseudonymizer subjects, IEventDeduplicator deduplicator)
{
    /// <summary>Länge der Spalte <c>FilePath</c> (<c>nvarchar(1000)</c>).</summary>
    public const int MaxPathLength = 1000;

    /// <summary>Pseudonymisiert Subjekt(e), berechnet den <c>EventKey</c> und kürzt überlange Pfade mit Flag.</summary>
    /// <param name="clientIpAddress">Bereits normalisierte Client-Adresse aus der 5145-Anreicherung, sonst <c>null</c>.</param>
    public async Task<PendingAuditEvent> CreateAsync(CorrelatedEvent e, EventOrigin origin, CancellationToken ct,
        string? clientIpAddress = null)
    {
        ArgumentNullException.ThrowIfNull(e);
        ArgumentNullException.ThrowIfNull(origin);

        var subjectKey = await subjects.PseudonymizeAsync(e.Subject, e.Timestamp, ct).ConfigureAwait(false);

        string? ambiguity = null;
        if (e.AmbiguousCandidates.Count > 0)
        {
            var keys = new List<string>(e.AmbiguousCandidates.Count);
            foreach (var candidate in e.AmbiguousCandidates)
                keys.Add(await subjects.PseudonymizeAsync(candidate, e.Timestamp, ct).ConfigureAwait(false));
            ambiguity = JsonSerializer.Serialize(keys);
        }

        // EventKey über den vollständigen kanonischen Pfad, damit gekürzte Pfade unterscheidbar bleiben
        var eventKey = deduplicator.ComputeKey(origin.MachineName, e);
        var (filePath, truncated) = Truncate(e.DisplayPath);
        var (oldPath, oldTruncated) = e.OldPath is null ? (null, false) : Truncate(e.OldPath);

        return new PendingAuditEvent(
            eventKey,
            origin.MachineName,
            origin.MonitoredServerId,
            origin.MonitoredShareId,
            filePath,
            truncated || oldTruncated,
            oldPath,
            e.Action.ToString(),
            subjectKey,
            e.Timestamp,
            e.AttributionState.ToString(),
            e.CorrelationConfidence,
            ambiguity,
            clientIpAddress);
    }

    private static (string Path, bool Truncated) Truncate(string path) =>
        path.Length > MaxPathLength ? (path[..MaxPathLength], true) : (path, false);
}

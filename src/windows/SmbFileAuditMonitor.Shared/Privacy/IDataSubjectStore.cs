using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>
/// Persistenz der Tabelle <c>DataSubjects</c> – der einzige Ort mit Klaridentität (Spec 10.1).
/// </summary>
public interface IDataSubjectStore
{
    /// <summary>Id zu einem Pseudonymschlüssel oder <c>null</c>.</summary>
    Task<long?> FindIdAsync(string subjectKey, CancellationToken ct);

    /// <summary>Legt das Subjekt an oder aktualisiert Identität und <c>LastSeen</c>; liefert die Id.</summary>
    Task<long> UpsertAsync(string subjectKey, SubjectIdentity identity, DateTime seenUtc, CancellationToken ct);
}

/// <summary>
/// Zu einem bestehenden Pseudonym wurde eine abweichende SID gemeldet (Verdacht auf Überschreibung). Die Zeile
/// bleibt unverändert; der Vorfall steht im <c>AppAuditLog</c>. Die Meldung enthält keine Klaridentität.
/// </summary>
public sealed class SubjectIdentityConflictException(string subjectKey)
    : InvalidOperationException($"Pseudonym {subjectKey}: gemeldete SID weicht von der gespeicherten ab.")
{
    /// <summary>Betroffener Pseudonymschlüssel.</summary>
    public string SubjectKey { get; } = subjectKey;
}

namespace SmbFileAuditMonitor.Shared.Operations;

/// <summary>Ergebnis einer Dead-Letter-Aktion (Spec 7.7); entspricht dem Rückgabewert der Admin-Prozeduren.</summary>
public enum DeadLetterOutcome
{
    /// <summary>Ereignis neu ins Ledger geschrieben, Eintrag erledigt.</summary>
    Replayed,

    /// <summary>EventKey stand bereits im Ledger; nichts geschrieben, Eintrag erledigt (Idempotenz).</summary>
    AlreadyInLedger,

    /// <summary>Eintrag war bereits erneut eingespielt; keine Änderung.</summary>
    AlreadyReplayed,

    /// <summary>Eintrag verworfen.</summary>
    Discarded,

    /// <summary>Eintrag war bereits verworfen; keine Änderung.</summary>
    AlreadyDiscarded,

    /// <summary>Ein <c>SubjectKey</c> fehlt in <c>DataSubjects</c>; Eintrag bleibt offen, Versuch gezählt.</summary>
    Unresolved,

    /// <summary>Der EventKey gehört im Ledger einem anderen Server; Eintrag bleibt offen.</summary>
    Conflict,

    /// <summary>Nutzlast unbrauchbar (Pflichtfeld fehlt, Freigabe passt nicht zum Server); Eintrag bleibt offen.</summary>
    Invalid,

    /// <summary>Unbekannte Id.</summary>
    NotFound,
}

/// <summary>Admin-Aktionen auf <c>dbo.DeadLetterEvents</c>; jede Aktion wird im <c>AppAuditLog</c> vermerkt.</summary>
public interface IDeadLetterAdmin
{
    /// <summary>Spielt den Eintrag erneut in das Ledger ein (idempotent über den EventKey).</summary>
    Task<DeadLetterOutcome> ReplayAsync(long id, string actor, string? sourceIp, CancellationToken ct);

    /// <summary>Verwirft den Eintrag mit Begründung.</summary>
    Task<DeadLetterOutcome> DiscardAsync(long id, string actor, string reason, string? sourceIp, CancellationToken ct);
}

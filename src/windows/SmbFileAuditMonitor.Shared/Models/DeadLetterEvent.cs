namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Nicht schreib- oder korrelierbares Ereignis nach allen Wiederholungen (<c>dbo.DeadLetterEvents</c>).</summary>
public sealed class DeadLetterEvent
{
    public long Id { get; set; }

    public DateTime CapturedOn { get; set; }

    public int MonitoredServerId { get; set; }

    /// <summary>Pseudonymisierte Nutzlast (nur SubjectId, nie Benutzername/SID).</summary>
    public string RawPayloadJson { get; set; } = string.Empty;

    public string FailureReason { get; set; } = string.Empty;

    public int AttemptCount { get; set; }

    /// <summary>Pending|Replayed|Discarded.</summary>
    public string Status { get; set; } = string.Empty;

    public DateTime? ResolvedOn { get; set; }

    /// <summary>Datenbank-Login des schreibenden Watchers (<c>ORIGINAL_LOGIN()</c>); das Replay prüft dessen Bindung an den Server.</summary>
    public string? WriterPrincipal { get; set; }
}

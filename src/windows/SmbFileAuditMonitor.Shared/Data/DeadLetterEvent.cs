namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Events die nach wiederholten Schreibversuchen nicht in die Datenbank konnten.
/// Pseudonymisiert — keine Klartext-Identität.
/// </summary>
public sealed class DeadLetterEvent
{
    public long Id { get; set; }
    public DateTime CapturedOn { get; set; }
    public int MonitoredServerId { get; set; }
    public string RawPayloadJson { get; set; } = string.Empty;
    public string FailureReason { get; set; } = string.Empty;
    public int AttemptCount { get; set; }
    public string Status { get; set; } = "Pending";
    public DateTime? ResolvedOn { get; set; }
}

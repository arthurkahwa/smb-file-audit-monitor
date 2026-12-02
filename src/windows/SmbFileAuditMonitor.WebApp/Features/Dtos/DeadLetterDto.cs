namespace SmbFileAuditMonitor.WebApp.Features.Dtos;

/// <summary>DTO für ein Totenschlangen-Ereis (Spec Component 7).</summary>
public sealed class DeadLetterEvent
{
    public long Id { get; set; }
    public DateTime CapturedAt { get; set; }
    public int MonitoredServerId { get; set; }
    public string RawPayloadJson { get; set; } = string.Empty;
    public string FailureReason { get; set; } = string.Empty;
    public int AttemptCount { get; set; }
    public string Status { get; set; } = string.Empty;
    public DateTime? ResolvedAt { get; set; }
}

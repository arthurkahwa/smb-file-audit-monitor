namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Security-Event-Log-Raumfahrt-Ergebnisse.
/// </summary>
public sealed class EventLogScrubRecord
{
    public long Id { get; set; }
    public int MonitoredServerId { get; set; }
    public DateTime ScrubTimestamp { get; set; }
    public int EventsProcessed { get; set; }
    public int EventsScrubbed { get; set; }
    public string TriggerType { get; set; } = "Scheduled";
    public int DurationMs { get; set; }
}

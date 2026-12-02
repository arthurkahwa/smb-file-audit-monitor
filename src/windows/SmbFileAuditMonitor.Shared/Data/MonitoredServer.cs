namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Ein Watcher-Instanz pro Dateiserver. Selbstregistrierung + Heartbeat.
/// </summary>
public sealed class MonitoredServer
{
    public int Id { get; set; }
    public string MachineName { get; set; } = string.Empty;
    public string InstanceId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public bool IsEnabled { get; set; } = true;
    public DateTime RegisteredOn { get; set; }
    public DateTime? LastHeartbeatOn { get; set; }
    public string? WatcherVersion { get; set; }
    public string? IpAddress { get; set; }
    public DateTime? LastScrubOn { get; set; }
    public bool EnableFileShareAuditing { get; set; }

    public ICollection<MonitoredShare> MonitoredShares { get; set; } = [];
    public ICollection<FileAuditEvent> FileAuditEvents { get; set; } = [];
}

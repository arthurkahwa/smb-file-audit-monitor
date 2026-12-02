namespace SmbFileAuditMonitor.WebApp.Dtos;

/// <summary>DTO für Überwachungsserver mit abgeleitetem Gesundheitsstatus.</summary>
public sealed class MonitoredServerDto
{
    public int Id { get; set; }
    public string MachineName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public bool IsEnabled { get; set; }
    public string HealthStatus { get; set; } = "Online";
    public DateTime RegisteredOn { get; set; }
    public DateTime? LastHeartbeatOn { get; set; }
    public string? WatcherVersion { get; set; }
    public string? IpAddress { get; set; }
    public DateTime? LastScrubOn { get; set; }
    public int ShareCount { get; set; }
    public int EnabledShareCount { get; set; }
    public long EventsToday { get; set; }
    public bool EnableFileShareAuditing { get; set; }
}

/// <summary>Herzschlag-DTO vom Watcher-Service.</summary>
public sealed class ServerHeartbeatDto
{
    public string MachineName { get; set; } = string.Empty;
    public string InstanceId { get; set; } = string.Empty;
    public string WatcherVersion { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public int ActiveWatcherCount { get; set; }
    public DateTime? LastScrubOn { get; set; }
}

/// <summary>Aktualisierungs-DTO für Server.</summary>
public sealed class UpdateServerDto
{
    public string? DisplayName { get; set; }
    public bool? IsEnabled { get; set; }
}

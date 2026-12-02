namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Eine Dateifreigabe pro Server.
/// </summary>
public sealed class MonitoredShare
{
    public int Id { get; set; }
    public int MonitoredServerId { get; set; }
    public MonitoredServer MonitoredServer { get; set; } = null!;
    public string UncPath { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public bool IsEnabled { get; set; } = true;
    public bool IncludeSubdirectories { get; set; } = true;
    public string FileFilter { get; set; } = "*.*";
    public DateTime CreatedOn { get; set; }
    public DateTime? LastEventOn { get; set; }
    public string? ExcludePatterns { get; set; }

    public ICollection<FileAuditEvent> FileAuditEvents { get; set; } = [];
}

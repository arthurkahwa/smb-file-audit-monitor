namespace SmbFileAuditMonitor.WebApp.Dtos;

/// <summary>DTO für überwachte Freigaben.</summary>
public sealed class MonitoredShareDto
{
    public int Id { get; set; }
    public int ServerId { get; set; }
    public string ServerName { get; set; } = string.Empty;
    public string UncPath { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public bool IsEnabled { get; set; }
    public bool IncludeSubdirectories { get; set; }
    public string FileFilter { get; set; } = "*.*";
    public DateTime CreatedOn { get; set; }
    public DateTime? LastEventOn { get; set; }
    public long TotalEvents { get; set; }
    public string? ExcludePatterns { get; set; }
}

/// <summary>Erstellungs-DTO für Freigaben.</summary>
public sealed class CreateShareDto
{
    public int ServerId { get; set; }
    public string UncPath { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public bool IncludeSubdirectories { get; set; } = true;
    public string FileFilter { get; set; } = "*.*";
    public string? ExcludePatterns { get; set; }
}

/// <summary>Aktualisierungs-DTO für Freigaben.</summary>
public sealed class UpdateShareDto
{
    public string? DisplayName { get; set; }
    public bool? IsEnabled { get; set; }
    public bool? IncludeSubdirectories { get; set; }
    public string? FileFilter { get; set; }
    public string? ExcludePatterns { get; set; }
}

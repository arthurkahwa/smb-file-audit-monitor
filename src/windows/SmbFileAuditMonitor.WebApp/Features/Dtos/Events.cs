namespace SmbFileAuditMonitor.WebApp.Dtos;

/// <summary>DTO für Events (enthalten aufgelösten Benutzernamen).</summary>
public sealed class FileAuditEventDto
{
    public long Id { get; set; }
    public string FilePath { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; }
    public string? OldFilePath { get; set; }
    public string ShareName { get; set; } = string.Empty;
    public int ServerId { get; set; }
    public string ServerName { get; set; } = string.Empty;
    public double? AnomalyScore { get; set; }
    public string? RiskLevel { get; set; }
    public bool? IsSuspicious { get; set; }
    public string? ClientIpAddress { get; set; }
}

/// <summary>Filterparameter für Event-Abfragen.</summary>
public sealed class AuditFilterDto
{
    public string? UserName { get; set; }
    public string? Action { get; set; }
    public string? FilePathContains { get; set; }
    public int? ShareId { get; set; }
    public int? ServerId { get; set; }
    public DateTime? From { get; set; }
    public DateTime? To { get; set; }
    public string? RiskLevel { get; set; }
    public bool? SuspiciousOnly { get; set; }
    public int Page { get; set; } = 1;
    public int PageSize { get; set; } = 50;
}

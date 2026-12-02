namespace SmbFileAuditMonitor.WebApp.Features.Dtos;

/// <summary>Einfache ML-Einsichten (Spec Component 1).</summary>
public sealed class MlInsightDto
{
    public int SuspiciousEventsToday { get; set; }
    public int HighRiskEventsToday { get; set; }
    public List<string> TopAnomalousUsers { get; set; } = [];
    public List<string> TopAnomalousFiles { get; set; } = [];
    public string? ActiveModelVersion { get; set; }
    public DateTime? ModelLastTrained { get; set; }
}

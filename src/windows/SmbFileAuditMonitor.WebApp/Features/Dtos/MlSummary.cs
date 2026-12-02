namespace SmbFileAuditMonitor.WebApp.Dtos;

/// <summary>Zähler für die ML-Übersichtsseite.</summary>
public sealed class OverviewCounters
{
    public int TotalEventsToday { get; set; }
    public int TotalEventsThisWeek { get; set; }
    public int SuspiciousToday { get; set; }
    public int CriticalToday { get; set; }
    public int HighRiskToday { get; set; }
    public int UniqueUsersToday { get; set; }
    public int ActiveShareCount { get; set; }
    public double AverageAnomalyScore { get; set; }
    public int EventsScrubbed24H { get; set; }
    public double PercentChangeFromYesterday { get; set; }
}

/// <summary>Eventvolumen pro Stunde.</summary>
public sealed class HourlyEventVolumeDto
{
    public DateTime Hour { get; set; }
    public int TotalEvents { get; set; }
    public int SuspiciousEvents { get; set; }
    public int? ForecastedEvents { get; set; }
    public double? AverageAnomalyScore { get; set; }
}

/// <summary>Risikoverteilung.</summary>
public sealed class RiskDistributionDto
{
    public string RiskLevel { get; set; } = string.Empty;
    public int Count { get; set; }
    public double Percentage { get; set; }
}

/// <summary>Aktionsaufschlüsselung.</summary>
public sealed class ActionBreakdownDto
{
    public string Action { get; set; } = string.Empty;
    public int Count { get; set; }
    public int SuspiciousCount { get; set; }
}

/// <summary>Benutzer-Risikoprofil.</summary>
public sealed class UserRiskProfileDto
{
    public string UserName { get; set; } = string.Empty;
    public int TotalEvents { get; set; }
    public int SuspiciousEvents { get; set; }
    public double AverageAnomalyScore { get; set; }
    public double DeviationFromBaseline { get; set; }
    public string HighestRiskLevel { get; set; } = "Low";
    public DateTime LastActivity { get; set; }
    public List<string> UnusualShares { get; set; } = [];
}

/// <summary>Aktivität pro Freigabe.</summary>
public sealed class ShareActivityDto
{
    public int ShareId { get; set; }
    public string ShareName { get; set; } = string.Empty;
    public int EventsToday { get; set; }
    public int SuspiciousToday { get; set; }
    public double AverageAnomalyScore { get; set; }
    public string TopUser { get; set; } = string.Empty;
}

/// <summary>Anomalie-Zeitlinie.</summary>
public sealed class AnomalyTimelineDto
{
    public DateTime Timestamp { get; set; }
    public double AverageScore { get; set; }
    public double MaxScore { get; set; }
    public int EventCount { get; set; }
    public double Threshold { get; set; }
}

/// <summary>Risikobewertung nach Dateityp.</summary>
public sealed class FileTypeRiskDto
{
    public string Extension { get; set; } = string.Empty;
    public int TotalEvents { get; set; }
    public int HighRiskEvents { get; set; }
    public double AverageRiskScore { get; set; }
}

/// <summary>Heatmap nach Stunde/Wochentag.</summary>
public sealed class HourOfDayHeatmapDto
{
    public int DayOfWeek { get; set; }
    public int Hour { get; set; }
    public int EventCount { get; set; }
    public double AverageAnomalyScore { get; set; }
}

/// <summary>Gesundheitsstatus der ML-Modelle.</summary>
public sealed class ModelHealthDto
{
    public string AnomalyModelStatus { get; set; } = "NoModel";
    public DateTime? AnomalyModelTrainedOn { get; set; }
    public double? AnomalyModelAccuracy { get; set; }
    public int? AnomalyModelTrainingEvents { get; set; }
    public string RiskModelStatus { get; set; } = "NoModel";
    public DateTime? RiskModelTrainedOn { get; set; }
    public double? RiskModelAccuracy { get; set; }
    public int? RiskModelTrainingEvents { get; set; }
    public DateTime? NextScheduledRetrain { get; set; }
}

/// <summary>Vollständige ML-Zusammenfassung.</summary>
public sealed class MlSummaryDto
{
    public OverviewCounters Counters { get; set; } = new();
    public List<HourlyEventVolumeDto> EventVolumeTimeline { get; set; } = [];
    public List<RiskDistributionDto> RiskDistribution { get; set; } = [];
    public List<ActionBreakdownDto> ActionBreakdown { get; set; } = [];
    public List<UserRiskProfileDto> TopRiskyUsers { get; set; } = [];
    public List<ShareActivityDto> ShareActivity { get; set; } = [];
    public List<AnomalyTimelineDto> AnomalyTimeline { get; set; } = [];
    public List<FileTypeRiskDto> FileTypeRisk { get; set; } = [];
    public List<HourOfDayHeatmapDto> HourOfDayHeatmap { get; set; } = [];
    public ModelHealthDto ModelHealth { get; set; } = new();
}

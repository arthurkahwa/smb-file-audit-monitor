namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Lauf des Event-Log-Scrubbers auf einem Server (<c>dbo.EventLogScrubRecords</c>).</summary>
public sealed class EventLogScrubRecord
{
    public long Id { get; set; }

    public int MonitoredServerId { get; set; }

    public DateTime ScrubTimestamp { get; set; }

    public int EventsProcessed { get; set; }

    public int EventsScrubbed { get; set; }

    /// <summary>Scheduled|OnDemand.</summary>
    public string TriggerType { get; set; } = string.Empty;

    public int DurationMs { get; set; }

    /// <summary>Completed|Failed|DataAtRisk.</summary>
    public string Outcome { get; set; } = "Completed";

    /// <summary>Bei DataAtRisk: erste gefährdete RecordId (keine Identität).</summary>
    public long? RiskFromRecordId { get; set; }

    /// <summary>Bei DataAtRisk: letzte gefährdete RecordId; <c>null</c> = unbekannt.</summary>
    public long? RiskToRecordId { get; set; }
}

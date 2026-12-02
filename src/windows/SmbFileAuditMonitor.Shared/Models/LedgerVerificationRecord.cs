namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Ergebnis einer Ledger-Manipulationsprüfung (<c>dbo.LedgerVerificationRecords</c>).</summary>
public sealed class LedgerVerificationRecord
{
    public long Id { get; set; }

    public DateTime VerifiedOn { get; set; }

    /// <summary>false = MANIPULATION ERKANNT (kritischer Alarm).</summary>
    public bool Succeeded { get; set; }

    /// <summary>Scheduled|OnDemand.</summary>
    public string TriggerType { get; set; } = string.Empty;

    /// <summary>Herkunft des vertrauenswürdigen Digests.</summary>
    public string? DigestSource { get; set; }

    public string? FailureDetail { get; set; }

    public int DurationMs { get; set; }
}

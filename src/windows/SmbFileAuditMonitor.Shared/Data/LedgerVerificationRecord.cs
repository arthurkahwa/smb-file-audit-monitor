namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Tamper-Evidence-Verifikationsergebnisse.
/// </summary>
public sealed class LedgerVerificationRecord
{
    public long Id { get; set; }
    public DateTime VerifiedOn { get; set; }
    public bool Succeeded { get; set; }
    public string TriggerType { get; set; } = "Scheduled";
    public string? DigestSource { get; set; }
    public string? FailureDetail { get; set; }
    public int DurationMs { get; set; }
}

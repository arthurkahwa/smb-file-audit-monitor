namespace SmbFileAuditMonitor.WebApp.Features.Dtos;

/// <summary>Ledger-Verifikations-Ergebnis (Spec Component 1).</summary>
public sealed class LedgerVerificationDto
{
    public bool Succeeded { get; set; }
    public DateTime VerifiedAt { get; set; }
    public string? FailureDetail { get; set; }
    public string? DigestSource { get; set; }
    public int DurationMs { get; set; }
}

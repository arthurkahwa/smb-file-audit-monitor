namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// SACL-/Audit-Richtlinien-Checks pro Freigabe.
/// </summary>
public sealed class AuditConfigCheckRecord
{
    public long Id { get; set; }
    public int MonitoredShareId { get; set; }
    public DateTime CheckedOn { get; set; }
    public bool AuditPolicyOk { get; set; }
    public bool SaclPresent { get; set; }
    public bool Reachable { get; set; }
    public bool? FileShareAuditPolicyOk { get; set; }
    public string? Detail { get; set; }
}

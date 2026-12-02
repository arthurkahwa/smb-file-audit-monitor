namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Ergebnis der SACL-/Audit-Policy-Prüfung einer Freigabe (<c>dbo.AuditConfigCheckRecords</c>).</summary>
public sealed class AuditConfigCheckRecord
{
    public long Id { get; set; }

    public int MonitoredShareId { get; set; }

    public DateTime CheckedOn { get; set; }

    /// <summary>„Objektzugriff überwachen“ aktiv.</summary>
    public bool AuditPolicyOk { get; set; }

    public bool SaclPresent { get; set; }

    public bool Reachable { get; set; }

    /// <summary>null = Server nicht für File-Share-Auditing markiert (nicht anwendbar).</summary>
    public bool? FileShareAuditPolicyOk { get; set; }

    public string? Detail { get; set; }
}

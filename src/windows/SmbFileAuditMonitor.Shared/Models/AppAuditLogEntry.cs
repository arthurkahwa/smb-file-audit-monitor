namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Eintrag im Anwendungs-Audit-Log der Admin-Aktionen (<c>dbo.AppAuditLog</c>).</summary>
public sealed class AppAuditLogEntry
{
    public long Id { get; set; }

    /// <summary>DOMÄNE\admin (Klarname des Administrators, bewusst kein Pseudonym).</summary>
    public string ActorName { get; set; } = string.Empty;

    /// <summary>Login|ShareCreated|ShareDeleted|ScrubTriggered|ErasureExecuted|…</summary>
    public string Action { get; set; } = string.Empty;

    public string? ResourceType { get; set; }

    public string? ResourceId { get; set; }

    public string? Detail { get; set; }

    /// <summary>Zeitpunkt der Aktion (UTC), vom Server gesetzt.</summary>
    public DateTime ActedOn { get; set; }

    public string? SourceIpAddress { get; set; }

    /// <summary>Success|Failure|Denied.</summary>
    public string Result { get; set; } = string.Empty;

    public string? ErrorReason { get; set; }
}

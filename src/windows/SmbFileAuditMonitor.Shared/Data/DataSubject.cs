namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Einzige Stelle mit Klartext-Identität.
/// 3-Jahres-Fenster, danach Crypto-Shred (NULLEN von UserName/Sid/DisplayName).
/// </summary>
public sealed class DataSubject
{
    public long Id { get; set; }
    public string SubjectKey { get; set; } = string.Empty;
    public string? UserName { get; set; }
    public string? DisplayName { get; set; }
    public string? Sid { get; set; }
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
    public bool LegalHold { get; set; }
    public DateTime? ErasureRequestedOn { get; set; }
    public DateTime? ErasedOn { get; set; }

    // Navigation
    public ICollection<FileAuditEvent> FileAuditEvents { get; set; } = [];
}

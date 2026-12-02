namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>
/// Betroffene Person (DSGVO), <c>dbo.DataSubjects</c>: einziger Ort der Klaridentität.
/// Nach Ablauf der Aufbewahrung werden <see cref="UserName"/>, <see cref="DisplayName"/> und
/// <see cref="Sid"/> genullt (Crypto-Shred); die Id bleibt als Pseudonym im Ledger.
/// </summary>
public sealed class DataSubject
{
    /// <summary>Pseudonym, das im Ledger verwendet wird.</summary>
    public long Id { get; set; }

    /// <summary>Stabiles opakes Token (HMAC der SID), eindeutig.</summary>
    public string SubjectKey { get; set; } = string.Empty;

    /// <summary>DOMÄNE\sAMAccountName; nach dem Shred null.</summary>
    public string? UserName { get; set; }

    public string? DisplayName { get; set; }

    public string? Sid { get; set; }

    public DateTime FirstSeen { get; set; }

    public DateTime LastSeen { get; set; }

    /// <summary>Blockiert die Löschung, solange gesetzt.</summary>
    public bool LegalHold { get; set; }

    public DateTime? ErasureRequestedOn { get; set; }

    /// <summary>Zeitpunkt des Crypto-Shreds; nicht null ⇒ Identität entfernt.</summary>
    public DateTime? ErasedOn { get; set; }
}

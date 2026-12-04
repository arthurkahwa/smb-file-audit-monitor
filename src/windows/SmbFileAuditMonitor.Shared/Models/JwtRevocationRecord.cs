namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>
/// Eintrag der JWT-Sperrliste (<c>dbo.JwtRevocations</c>, Issue #71). Geschrieben und gelesen wird ausschließlich über
/// <c>SqlJwtRevocationStore</c> der Web-App; das Mapping hält das Lesemodell deckungsgleich mit dem DDL.
/// </summary>
public sealed class JwtRevocationRecord
{
    /// <summary><c>Token</c> oder <c>User</c>.</summary>
    public string RevocationKind { get; set; } = string.Empty;

    /// <summary><c>jti</c> bzw. Anmeldename in Großschreibung.</summary>
    public string RevocationKey { get; set; } = string.Empty;

    /// <summary>Zeitpunkt der Sperre (UTC).</summary>
    public DateTime RevokedOn { get; set; }

    /// <summary>Ab hier ist die Sperre bedeutungslos und wird entfernt (UTC).</summary>
    public DateTime ExpiresOn { get; set; }
}

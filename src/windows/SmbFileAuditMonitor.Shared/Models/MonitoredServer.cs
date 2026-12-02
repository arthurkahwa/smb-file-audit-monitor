namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Überwachter Dateiserver, eine Zeile je Watcher-Instanz (<c>dbo.MonitoredServers</c>).</summary>
public sealed class MonitoredServer
{
    public int Id { get; set; }

    /// <summary>Hostname, eindeutig (kann sich ändern, ist nicht der Schlüssel).</summary>
    public string MachineName { get; set; } = string.Empty;

    /// <summary>Beim Watcher-Start erzeugte, umbenennungsfeste Kennung.</summary>
    public Guid InstanceId { get; set; }

    public string DisplayName { get; set; } = string.Empty;

    public bool IsEnabled { get; set; }

    public DateTime RegisteredOn { get; set; }

    public DateTime? LastHeartbeatOn { get; set; }

    public string? WatcherVersion { get; set; }

    public string? IpAddress { get; set; }

    public DateTime? LastScrubOn { get; set; }

    /// <summary>Admin-Opt-in für die optionale 5140/5145-Client-IP-Anreicherung.</summary>
    public bool EnableFileShareAuditing { get; set; }

    /// <summary>
    /// Datenbank-Login (<c>ORIGINAL_LOGIN()</c>), an den die Zeile bei der Registrierung gebunden wurde; <c>null</c> =
    /// vom Admin vorbereitet, noch nicht übernommen. Nur Admin-Ansicht, der Watcher kann sie nicht lesen.
    /// </summary>
    public string? DbPrincipal { get; set; }

    /// <summary>
    /// Vom Admin vorab hinterlegter Login: nur dieser darf eine noch ungebundene Zeile bei der Registrierung binden.
    /// </summary>
    public string? ExpectedDbPrincipal { get; set; }
}

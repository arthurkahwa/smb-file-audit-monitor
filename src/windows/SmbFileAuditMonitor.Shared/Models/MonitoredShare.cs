namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Überwachte Freigabe auf genau einem <see cref="MonitoredServer"/> (<c>dbo.MonitoredShares</c>).</summary>
public sealed class MonitoredShare
{
    public int Id { get; set; }

    public int MonitoredServerId { get; set; }

    public MonitoredServer MonitoredServer { get; set; } = null!;

    /// <summary>\\SERVER\Freigabe.</summary>
    public string UncPath { get; set; } = string.Empty;

    /// <summary>Lokaler Pfad auf dem Server, bei der Registrierung aufgelöst.</summary>
    public string? LocalPath { get; set; }

    public string DisplayName { get; set; } = string.Empty;

    public bool IsEnabled { get; set; }

    /// <summary>Gesetzt, wenn <see cref="LocalPath"/> nicht aufgelöst werden konnte.</summary>
    public bool Unresolved { get; set; }

    public bool IncludeSubdirectories { get; set; }

    /// <summary>z. B. <c>*.txt;*.xlsx</c>.</summary>
    public string? FileFilter { get; set; }

    /// <summary>JSON-Array der Ausschlussmuster.</summary>
    public string? ExcludePatterns { get; set; }

    /// <summary>Opt-in für Lese-Auditing (sehr verrauscht, Standard aus).</summary>
    public bool EnableReadAuditing { get; set; }

    public DateTime CreatedOn { get; set; }

    public DateTime? LastEventOn { get; set; }
}

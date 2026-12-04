namespace SmbFileAuditMonitor.WebApp.Servers;

/// <summary>Überwachter Dateiserver mit abgeleitetem Zustand. Enthält bewusst weder IP noch Datenbank-Login.</summary>
/// <param name="Status"><c>Online</c>, <c>Offline</c> oder <c>Disabled</c>.</param>
/// <param name="AuditProblemCount">Zahl aktiver Freigaben mit roter oder gelber Audit-Warnung.</param>
public sealed record ServerDto(
    int Id,
    string DisplayName,
    string MachineName,
    string Status,
    DateTimeOffset? LastHeartbeatOn,
    string? WatcherVersion,
    DateTimeOffset? LastScrubOn,
    int ShareCount,
    int AuditProblemCount,
    bool EnableFileShareAuditing);

/// <summary>Audit-Konfigurationsstatus einer Freigabe.</summary>
/// <param name="State">Ok, NotChecked, Disabled, Unresolved, Unreachable, AuditingNotConfigured, FileShareAuditPolicyMissing.</param>
/// <param name="Severity"><c>None</c>, <c>Warning</c> oder <c>Critical</c> (rot).</param>
/// <param name="CheckedOn">Zeitpunkt der letzten Prüfung (UTC), <c>null</c> = nie geprüft.</param>
public sealed record AuditStatusDto(string State, string Severity, DateTimeOffset? CheckedOn);

/// <summary>Überwachte Freigabe mit Coverage und Audit-Status.</summary>
/// <param name="CoverageOn">Ende des letzten abgeschlossenen Abgleichs = lückenlos abgedeckt bis hierhin (UTC).</param>
public sealed record ShareDto(
    int Id,
    int ServerId,
    string ServerName,
    string UncPath,
    string DisplayName,
    bool IsEnabled,
    bool Unresolved,
    bool IncludeSubdirectories,
    bool EnableReadAuditing,
    DateTimeOffset? LastEventOn,
    DateTimeOffset? CoverageOn,
    AuditStatusDto Audit);

/// <summary>Änderung an einem Server (nur gesetzte Felder werden übernommen).</summary>
public sealed record UpdateServerDto(string? DisplayName, bool? IsEnabled);

/// <summary>Änderung an einer Freigabe (nur gesetzte Felder werden übernommen).</summary>
public sealed record UpdateShareDto(string? DisplayName, bool? IsEnabled, bool? EnableReadAuditing);

/// <summary>Lesezugriff auf Server und Freigaben samt abgeleitetem Zustand.</summary>
public interface IServerOverviewQuery
{
    /// <summary>Alle Server, nach Anzeigename.</summary>
    Task<IReadOnlyList<ServerDto>> GetServersAsync(CancellationToken cancellationToken);

    /// <summary>Ein Server oder <c>null</c>.</summary>
    Task<ServerDto?> GetServerAsync(int id, CancellationToken cancellationToken);

    /// <summary>Freigaben, optional auf einen Server beschränkt.</summary>
    Task<IReadOnlyList<ShareDto>> GetSharesAsync(int? serverId, CancellationToken cancellationToken);

    /// <summary>Eine Freigabe oder <c>null</c>.</summary>
    Task<ShareDto?> GetShareAsync(int id, CancellationToken cancellationToken);
}

/// <summary>Verwaltung (nur Administratoren); jede Änderung wird im Anwendungs-Audit-Log festgehalten.</summary>
public interface IServerAdmin
{
    /// <summary>Ändert einen Server; <c>false</c>, wenn er nicht existiert.</summary>
    Task<bool> UpdateServerAsync(int id, UpdateServerDto dto, string actor, string? sourceIp, CancellationToken cancellationToken);

    /// <summary>Ändert eine Freigabe; <c>false</c>, wenn sie nicht existiert.</summary>
    Task<bool> UpdateShareAsync(int id, UpdateShareDto dto, string actor, string? sourceIp, CancellationToken cancellationToken);
}

/// <summary>Konfiguration Abschnitt <c>Servers</c>.</summary>
public sealed class ServerOptions
{
    /// <summary>Abschnittsname.</summary>
    public const string SectionName = "Servers";

    /// <summary>Erwartetes Herzschlag-Intervall des Watchers in Sekunden; offline ab dem Doppelten.</summary>
    public int HeartbeatIntervalSeconds { get; set; } = 30;
}

namespace SmbFileAuditMonitor.Shared.Watcher;

/// <summary>
/// Identität einer Watcher-Installation (Spec Component 3, <c>ServerIdentity</c>). Der Schlüssel ist die
/// <see cref="InstanceId"/>; der Maschinenname darf sich ändern (Umbenennung des Servers).
/// </summary>
public sealed record WatcherIdentity
{
    /// <summary>Erzeugt die Identität.</summary>
    /// <exception cref="ArgumentException">Leere InstanceId oder leerer Maschinenname.</exception>
    public WatcherIdentity(Guid instanceId, string machineName, string? displayName, string? watcherVersion, string? ipAddress)
    {
        if (instanceId == Guid.Empty)
            throw new ArgumentException("Die InstanceId darf nicht leer sein.", nameof(instanceId));
        ArgumentException.ThrowIfNullOrWhiteSpace(machineName);
        InstanceId = instanceId;
        MachineName = machineName;
        DisplayName = displayName;
        WatcherVersion = watcherVersion;
        IpAddress = ipAddress;
    }

    /// <summary>Beim ersten Start erzeugte GUID, lokal persistiert.</summary>
    public Guid InstanceId { get; }

    /// <summary><c>Environment.MachineName</c>.</summary>
    public string MachineName { get; }

    /// <summary>Anzeigename; wird nur bei der Erstregistrierung übernommen (danach pflegt ihn der Admin).</summary>
    public string? DisplayName { get; }

    /// <summary>Assembly-Version des Watchers.</summary>
    public string? WatcherVersion { get; }

    /// <summary>Zuletzt gemeldete IP-Adresse (informativ).</summary>
    public string? IpAddress { get; }
}

/// <summary>Ergebnis der Registrierung.</summary>
/// <param name="MonitoredServerId">Id der Zeile in <c>MonitoredServers</c>.</param>
/// <param name="IsEnabled">
/// Ob der Server in der DB aktiviert ist. Neu selbstregistrierte Server sind deaktiviert, bis ein Admin sie
/// freigibt; bis dahin nur Heartbeat, keine Überwachung und kein Schreiben ins Ledger.
/// </param>
public sealed record WatcherRegistration(int MonitoredServerId, bool IsEnabled);

/// <summary>Eine Zeile aus <c>MonitoredShares</c> wie in der DB gespeichert.</summary>
public sealed record MonitoredShareRow(
    int Id,
    string UncPath,
    string? LocalPath,
    string DisplayName,
    bool IsEnabled,
    bool Unresolved,
    bool IncludeSubdirectories,
    string? FileFilter,
    string? ExcludePatterns,
    bool EnableReadAuditing);

/// <summary>
/// Datenzugriff des Watchers auf seine Registrierung. Schreibzugriffe laufen ausschließlich über
/// gespeicherte Prozeduren, die nur die eigene Zeile (Schlüssel <c>InstanceId</c>) ändern.
/// </summary>
public interface IWatcherRegistry
{
    /// <summary>Legt die Zeile an oder aktualisiert sie idempotent anhand der InstanceId.</summary>
    Task<WatcherRegistration> RegisterAsync(WatcherIdentity identity, CancellationToken ct);

    /// <summary>Aktualisiert Heartbeat und Gesundheitsfelder; liefert <c>IsEnabled</c>.</summary>
    Task<bool> HeartbeatAsync(Guid instanceId, string? watcherVersion, string? ipAddress, DateTime? lastScrubOn, CancellationToken ct);

    /// <summary>Speichert den aufgelösten lokalen Pfad; <c>null</c> markiert die Freigabe als <c>Unresolved</c>.</summary>
    Task SetShareLocalPathAsync(Guid instanceId, int shareId, string? localPath, CancellationToken ct);

    /// <summary>
    /// Liest die Freigaben des eigenen Servers (aktivierte und deaktivierte) über <c>usp_Watcher_GetMyConfig</c>;
    /// <c>role_watcher</c> hat kein SELECT auf <c>MonitoredServers</c>/<c>MonitoredShares</c>.
    /// </summary>
    Task<IReadOnlyList<MonitoredShareRow>> LoadSharesAsync(Guid instanceId, CancellationToken ct);
}

/// <summary>Uhr des SQL-Servers (<c>SELECT SYSUTCDATETIME()</c>) für die Abweichungsprüfung.</summary>
public interface IServerClock
{
    /// <summary>Aktuelle UTC-Zeit des SQL-Servers.</summary>
    Task<DateTime> GetUtcNowAsync(CancellationToken ct);
}

/// <summary>Registriert den Watcher beim Start.</summary>
public sealed class WatcherRegistrar(IWatcherRegistry registry)
{
    /// <summary>Selbstregistrierung (idempotent).</summary>
    public Task<WatcherRegistration> RegisterAsync(WatcherIdentity identity, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return registry.RegisterAsync(identity, ct);
    }
}

/// <summary>Sendet einen Heartbeat mit den Gesundheitsfeldern, die das Schema vorsieht.</summary>
public sealed class HeartbeatReporter(IWatcherRegistry registry, WatcherIdentity identity)
{
    /// <summary>Ein Heartbeat; liefert, ob der Server in der DB aktiviert ist.</summary>
    public Task<bool> BeatAsync(DateTime? lastScrubOn, CancellationToken ct) =>
        registry.HeartbeatAsync(identity.InstanceId, identity.WatcherVersion, identity.IpAddress, lastScrubOn, ct);
}

using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>Speicherbasierter <see cref="IWatcherRegistry"/> für Unit-Tests.</summary>
internal sealed class FakeWatcherRegistry : IWatcherRegistry
{
    public List<WatcherIdentity> Registered { get; } = [];
    public List<(Guid InstanceId, string? Version, string? Ip, DateTime? ScrubOn)> Beats { get; } = [];
    public List<(Guid InstanceId, int ShareId, string? LocalPath)> LocalPathWrites { get; } = [];
    public List<MonitoredShareRow> Rows { get; } = [];
    public WatcherRegistration Registration { get; set; } = new(7, true);
    public volatile bool EnabledOnHeartbeat = true;

    /// <summary>So viele Registrierungsversuche schlagen zunächst mit <see cref="TimeoutException"/> fehl.</summary>
    public int FailRegistrations { get; set; }

    public int RegisterAttempts { get; private set; }

    /// <summary>Ausnahme für die fehlschlagenden Registrierungsversuche (Standard: <see cref="TimeoutException"/>).</summary>
    public Func<Exception> RegistrationError { get; set; } = () => new TimeoutException("SQL nicht erreichbar");

    /// <summary>Wirft der Heartbeat, solange gesetzt.</summary>
    public volatile Exception? HeartbeatError;

    public Task<WatcherRegistration> RegisterAsync(WatcherIdentity identity, CancellationToken ct)
    {
        RegisterAttempts++;
        if (FailRegistrations-- > 0)
            throw RegistrationError();
        Registered.Add(identity);
        return Task.FromResult(Registration);
    }

    public Task<bool> HeartbeatAsync(Guid instanceId, string? watcherVersion, string? ipAddress, DateTime? lastScrubOn, CancellationToken ct)
    {
        if (HeartbeatError is { } error)
            throw error;
        lock (Beats)
            Beats.Add((instanceId, watcherVersion, ipAddress, lastScrubOn));
        return Task.FromResult(EnabledOnHeartbeat);
    }

    public Task SetShareLocalPathAsync(Guid instanceId, int shareId, string? localPath, CancellationToken ct)
    {
        LocalPathWrites.Add((instanceId, shareId, localPath));
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<MonitoredShareRow>> LoadSharesAsync(Guid instanceId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<MonitoredShareRow>>(Rows.ToList());
}

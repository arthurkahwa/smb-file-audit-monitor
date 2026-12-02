using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>Selbstregistrierung und Heartbeat des Watchers (Spec Component 3, Architektur 0).</summary>
public class RegistrationAndHeartbeatTests
{
    private static readonly WatcherIdentity Identity =
        new(Guid.Parse("22222222-2222-2222-2222-222222222222"), "FS01", "Dateiserver 01", "1.2.3", "10.0.0.5");

    private readonly FakeWatcherRegistry _registry = new();

    [Fact]
    public async Task Registrar_UebergibtIdentitaetUndLiefertServerId()
    {
        var result = await new WatcherRegistrar(_registry).RegisterAsync(Identity, CancellationToken.None);

        Assert.Equal(Identity, Assert.Single(_registry.Registered));
        Assert.Equal(7, result.MonitoredServerId);
    }

    [Fact]
    public async Task Heartbeat_MeldetVersionIpUndScrub_UndLiefertIsEnabled()
    {
        var scrub = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        _registry.EnabledOnHeartbeat = false;
        var sut = new HeartbeatReporter(_registry, Identity);

        var enabled = await sut.BeatAsync(scrub, CancellationToken.None);

        Assert.False(enabled);
        Assert.Equal([(Identity.InstanceId, (string?)"1.2.3", (string?)"10.0.0.5", (DateTime?)scrub)], _registry.Beats);
    }

    [Fact]
    public void Identitaet_OhneMaschinenname_Wirft() =>
        Assert.Throws<ArgumentException>(() => new WatcherIdentity(Guid.NewGuid(), " ", null, null, null));

    [Fact]
    public void Identitaet_LeereInstanceId_Wirft() =>
        Assert.Throws<ArgumentException>(() => new WatcherIdentity(Guid.Empty, "FS01", null, null, null));
}

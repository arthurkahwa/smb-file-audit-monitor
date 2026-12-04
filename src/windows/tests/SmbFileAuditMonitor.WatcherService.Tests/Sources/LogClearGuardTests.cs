using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.WatcherService.Tests.Sources;

/// <summary>Erkennung eines Löschens des Security-Protokolls (1102) unabhängig von der RecordId (#64).</summary>
public class LogClearGuardTests
{
    private static readonly DateTime T0 = new(2026, 12, 2, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void AltesEreignisVorDemAbonnement_loest_keinen_Reset_aus()
    {
        var guard = new LogClearGuard(T0);

        Assert.False(guard.ShouldReset(T0.AddMinutes(-5)));
    }

    [Fact]
    public void NeuesEreignis_loest_Reset_aus_dasselbe_nur_einmal()
    {
        var guard = new LogClearGuard(T0);

        Assert.True(guard.ShouldReset(T0.AddSeconds(3)));
        Assert.False(guard.ShouldReset(T0.AddSeconds(3)));
    }

    [Fact]
    public void SpaeteresLoeschen_wird_auch_mit_kleinerer_RecordId_erkannt()
    {
        // Die Guard kennt die RecordId bewusst nicht: nach einem Löschen beginnen die Ids neu
        var guard = new LogClearGuard(T0);
        Assert.True(guard.ShouldReset(T0.AddSeconds(3)));

        Assert.True(guard.ShouldReset(T0.AddMinutes(10)));
    }
}

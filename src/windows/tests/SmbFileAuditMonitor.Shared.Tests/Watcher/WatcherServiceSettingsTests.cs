using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>
/// Optionsbindung des Watcher-Dienstes (#42): Standardwerte laut Spec, Abbildung auf die Bausteinoptionen,
/// Prüfung der Pflichtwerte und Frist des Herunterfahrens.
/// </summary>
public sealed class WatcherServiceSettingsTests
{
    private static WatcherServiceSettings Valid() => new()
    {
        Paths = { DataDirectory = Path.Combine(Path.GetTempPath(), "fw-settings") },
    };

    [Fact]
    public void Standardwerte_EntsprechenDerSpec()
    {
        var settings = Valid();

        var host = settings.ToHostOptions();
        Assert.Equal(TimeSpan.FromSeconds(30), host.HeartbeatInterval);
        Assert.Equal(TimeSpan.FromMinutes(10), host.ScrubInterval);
        Assert.Equal(new CorrelatorOptions(2000, 8000), settings.ToCorrelatorOptions());
        Assert.Equal(750, settings.ToCoalescerOptions().CoalesceWindowMs);
        Assert.Equal(2000, settings.ToClockSkewOptions().MaxClockSkewMs);
        Assert.Equal(60, settings.ToAuditConfigCheckOptions().SaclCheckIntervalMinutes);
        Assert.False(settings.ToAuditConfigCheckOptions().AutoRepairSacl);
        Assert.True(settings.ToScrubOptions().Enabled);
        Assert.False(settings.ToScrubOptions().ClearEnabled);
        Assert.False(settings.ToPipelineOptions().EnableFileShareAuditing);
    }

    [Fact]
    public void Abbildung_UebernimmtKonfigurierteWerte()
    {
        var settings = Valid();
        settings.ServerIdentity.HeartbeatIntervalSeconds = 15;
        settings.CollectionEngine.CorrelationWindowMs = 3000;
        settings.CollectionEngine.CorrelationGraceMs = 9000;
        settings.CollectionEngine.EnableFileShareAuditing = true;
        settings.CollectionEngine.EnableBaselineScan = false;
        settings.EventLogScrubSettings.EnableAutoScrub = false;
        settings.EventLogScrubSettings.ScrubIntervalMinutes = 3;
        settings.EventLogScrubSettings.ScrubBatchSize = 200;
        settings.EventLogScrubSettings.RetainRecentMinutes = 90;
        settings.WatcherSettings.ShutdownDeadlineSeconds = 40;

        Assert.Equal(TimeSpan.FromSeconds(15), settings.ToHostOptions().HeartbeatInterval);
        Assert.Equal(TimeSpan.FromMinutes(3), settings.ToHostOptions().ScrubInterval);
        Assert.Equal(new CorrelatorOptions(3000, 9000), settings.ToCorrelatorOptions());
        Assert.True(settings.ToPipelineOptions().EnableFileShareAuditing);
        Assert.Equal(40_000, settings.ToPipelineOptions().ShutdownDeadlineMs);
        Assert.False(settings.ToReconciliationOptions().EnableBaselineScan);
        var scrub = settings.ToScrubOptions();
        Assert.False(scrub.Enabled);
        Assert.Equal(200, scrub.BatchSize);
        Assert.Equal(TimeSpan.FromMinutes(90), scrub.SafetyMargin);
    }

    [Fact]
    public void Dateipfade_LiegenImDatenverzeichnis()
    {
        var settings = Valid();
        var dir = settings.Paths.DataDirectory!;

        Assert.Equal(dir, Path.GetDirectoryName(settings.SpoolPath));
        Assert.Equal(dir, Path.GetDirectoryName(settings.ScrubJournalPath));
        Assert.Equal(dir, Path.GetDirectoryName(settings.PendingIdentityPath));
        Assert.Equal(dir, Path.GetDirectoryName(settings.ReconciliationPath));
        Assert.Equal(dir, Path.GetDirectoryName(settings.InstanceIdPath));
        Assert.Equal(5, new[] { settings.SpoolPath, settings.ScrubJournalPath, settings.PendingIdentityPath,
            settings.ReconciliationPath, settings.InstanceIdPath }.Distinct().Count());
    }

    [Fact]
    public void FristDesHerunterfahrens_UmfasstPipelineFristMitReserve()
    {
        var settings = Valid();
        settings.WatcherSettings.ShutdownDeadlineSeconds = 25;

        Assert.True(settings.HostShutdownTimeout > TimeSpan.FromSeconds(25));
    }

    [Fact]
    public void Validierung_OhneDatenverzeichnis_Wirft()
    {
        var settings = new WatcherServiceSettings();

        var ex = Assert.Throws<InvalidOperationException>(settings.Validate);
        Assert.Contains("Paths:DataDirectory", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validierung_NichtPositiveIntervalle_Wirft(int value)
    {
        var settings = Valid();
        settings.ServerIdentity.HeartbeatIntervalSeconds = value;

        Assert.Throws<InvalidOperationException>(settings.Validate);
    }

    [Fact]
    public void Validierung_LoeschenOhneArchivverzeichnis_Wirft()
    {
        var settings = Valid();
        settings.EventLogScrubSettings.EnableClear = true;

        Assert.Throws<InvalidOperationException>(settings.Validate);
    }

    [Theory]
    [InlineData(10_000, 2_000, 1_000, 12_000)]
    [InlineData(8_000, 500, 8_000, 8_500)]
    [InlineData(750, 2_000, 8_000, 8_000)]
    public void Nachlaufzeit_ReichtImmerUeberCoalescingUndKorrelationsfenster(int coalesceMs, int windowMs, int graceMs, int erwartet)
    {
        // #64: Der Coalescer hält FSW-Ereignisse bis zu einem Fenster zurück. Verfiele ein Security-Ereignis vorher,
        // entstünde neben der FSW-Zeile eine zusätzliche NoFsEvent-Zeile
        var settings = Valid();
        settings.CollectionEngine.CoalesceWindowMs = coalesceMs;
        settings.CollectionEngine.CorrelationWindowMs = windowMs;
        settings.CollectionEngine.CorrelationGraceMs = graceMs;

        Assert.Equal(new CorrelatorOptions(windowMs, erwartet), settings.ToCorrelatorOptions());
    }

    [Fact]
    public void Validierung_GueltigeStandardwerte_WirftNicht() => Valid().Validate();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Protokollverzeichnis_LeerOderFehlend_LiegtUnterDemDatenverzeichnis(string? configured)
    {
        var settings = Valid();
        settings.Paths.LogDirectory = configured;

        settings.Validate();
        Assert.Equal(Path.Combine(settings.Paths.DataDirectory!, "logs"), settings.LogDirectoryPath);
    }

    [Fact]
    public void Protokollverzeichnis_Konfiguriert_WirdUebernommen()
    {
        var settings = Valid();
        settings.Paths.LogDirectory = @"C:\ProgramData\SmbFileAuditMonitor\Logs";

        settings.Validate();
        Assert.Equal(@"C:\ProgramData\SmbFileAuditMonitor\Logs", settings.LogDirectoryPath);
    }

    [Theory]
    [InlineData("logs")]
    [InlineData(@"..\logs")]
    public void Validierung_RelativesProtokollverzeichnis_Wirft(string configured)
    {
        var settings = Valid();
        settings.Paths.LogDirectory = configured;

        var ex = Assert.Throws<InvalidOperationException>(settings.Validate);
        Assert.Contains("Paths:LogDirectory", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Validierung_RelativesDatenverzeichnis_Wirft()
    {
        var settings = new WatcherServiceSettings { Paths = { DataDirectory = "data" } };

        var ex = Assert.Throws<InvalidOperationException>(settings.Validate);
        Assert.Contains("Paths:DataDirectory", ex.Message, StringComparison.Ordinal);
    }
}

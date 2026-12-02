using System.Globalization;
using Microsoft.Extensions.Configuration;
using SmbFileAuditMonitor.Shared.Settings;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>Gespeicherte Einstellungen überlagern die Watcher-Konfiguration (Issue #43), je Katalogschlüssel ein Verbraucher.</summary>
public sealed class WatcherStoredSettingsTests : IDisposable
{
    private readonly StoredSettingsSnapshot _snapshot = new();

    public void Dispose() => _snapshot.Dispose();

    private static IConfiguration BaseConfiguration() => new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
    {
        ["Paths:DataDirectory"] = @"C:\ProgramData\SmbFileAuditMonitor\Watcher",
        ["CollectionEngine:CoalesceWindowMs"] = "750",
    }).Build();

    private static string Effective(WatcherServiceSettings s, string key) => key switch
    {
        "CollectionEngine:CoalesceWindowMs" => Text(s.ToCoalescerOptions().CoalesceWindowMs),
        "CollectionEngine:CorrelationWindowMs" => Text(s.ToCorrelatorOptions().CorrelationWindowMs),
        "CollectionEngine:CorrelationGraceMs" => Text(s.ToCorrelatorOptions().CorrelationGraceMs),
        "CollectionEngine:MaxClockSkewMs" => Text(s.ToClockSkewOptions().MaxClockSkewMs),
        "CollectionEngine:SaclCheckIntervalMinutes" => Text(s.ToAuditConfigCheckOptions().SaclCheckIntervalMinutes),
        "CollectionEngine:EnableBaselineScan" => Flag(s.ToReconciliationOptions().EnableBaselineScan),
        "CollectionEngine:EnableDowntimeReconciliation" => Flag(s.ToReconciliationOptions().EnableDowntimeReconciliation),
        "CollectionEngine:WatchPermissionChanges" => Flag(s.ToPipelineOptions().WatchPermissionChanges),
        "EventLogScrubSettings:EnableAutoScrub" => Flag(s.ToScrubOptions().Enabled),
        "EventLogScrubSettings:ScrubIntervalMinutes" => Text((int)s.ToHostOptions().ScrubInterval.TotalMinutes),
        "EventLogScrubSettings:RetainRecentMinutes" => Text((int)s.ToScrubOptions().SafetyMargin.TotalMinutes),
        _ => throw new ArgumentOutOfRangeException(nameof(key), key, "Kein Verbraucher im Watcher."),
    };

    private static string Text(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Flag(bool value) => value ? "true" : "false";

    public static TheoryData<string> WatcherKeys()
    {
        var data = new TheoryData<string>();
        foreach (var d in SettingsCatalog.All.Where(d => d.Key.StartsWith("CollectionEngine:", StringComparison.Ordinal)
                                                         || d.Key.StartsWith("EventLogScrubSettings:", StringComparison.Ordinal)))
            data.Add(d.Key);
        return data;
    }

    [Theory]
    [InlineData("CollectionEngine:CoalesceWindowMs", "900")]
    [InlineData("CollectionEngine:CorrelationWindowMs", "3000")]
    [InlineData("CollectionEngine:CorrelationGraceMs", "9000")]
    [InlineData("CollectionEngine:MaxClockSkewMs", "1000")]
    [InlineData("CollectionEngine:SaclCheckIntervalMinutes", "30")]
    [InlineData("CollectionEngine:EnableBaselineScan", "false")]
    [InlineData("CollectionEngine:EnableDowntimeReconciliation", "false")]
    [InlineData("CollectionEngine:WatchPermissionChanges", "false")]
    [InlineData("EventLogScrubSettings:EnableAutoScrub", "false")]
    [InlineData("EventLogScrubSettings:ScrubIntervalMinutes", "20")]
    [InlineData("EventLogScrubSettings:RetainRecentMinutes", "120")]
    public void Gespeicherter_Wert_wird_vom_Watcher_genutzt(string key, string value)
    {
        Assert.True(SettingsCatalog.TryGet(key, out _));
        _snapshot.Replace(new Dictionary<string, string> { [key] = value });

        var settings = WatcherServiceSettings.Load(BaseConfiguration(), _snapshot);

        Assert.Equal(value, Effective(settings, key));
    }

    [Fact]
    public void Ohne_gespeicherte_Werte_gilt_die_Konfiguration()
    {
        var settings = WatcherServiceSettings.Load(BaseConfiguration(), _snapshot);

        Assert.Equal(750, settings.CollectionEngine.CoalesceWindowMs);
        Assert.True(settings.CollectionEngine.WatchPermissionChanges);
    }

    [Fact]
    public void Umgebungsspezifische_Pfade_kommen_nie_aus_der_Ablage()
    {
        // Der Snapshot enthält nur Katalogschlüssel; selbst ein eingeschleuster Pfad würde nicht gebunden
        _snapshot.Replace(new Dictionary<string, string> { ["Paths:DataDirectory"] = @"\\fremd\share" });

        var settings = WatcherServiceSettings.Load(BaseConfiguration(), _snapshot);

        Assert.Equal(@"C:\ProgramData\SmbFileAuditMonitor\Watcher", settings.Paths.DataDirectory);
    }

    [Theory]
    [MemberData(nameof(WatcherKeys))]
    public void Grenzwerte_des_Katalogs_ergeben_eine_gueltige_Watcher_Konfiguration(string key)
    {
        Assert.True(SettingsCatalog.TryGet(key, out var definition));
        var bounds = definition.Kind == SettingKind.Toggle
            ? new[] { "true", "false" }
            : new[] { definition.Min.ToString("G29", CultureInfo.InvariantCulture), definition.Max.ToString("G29", CultureInfo.InvariantCulture), definition.Fallback };

        foreach (var value in bounds)
        {
            _snapshot.Replace(new Dictionary<string, string> { [key] = value });
            var settings = WatcherServiceSettings.Load(BaseConfiguration(), _snapshot);

            settings.Validate();
            settings.ToScrubOptions().Validate();
            _ = settings.ToAuditConfigCheckOptions();
            _ = settings.ToClockSkewOptions();
            settings.ToPipelineOptions().Validate();
        }
    }
}

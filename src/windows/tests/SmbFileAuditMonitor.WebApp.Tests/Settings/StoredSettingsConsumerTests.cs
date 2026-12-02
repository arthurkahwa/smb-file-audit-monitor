using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Settings;
using SmbFileAuditMonitor.WebApp.Events;
using SmbFileAuditMonitor.WebApp.Ledger;
using SmbFileAuditMonitor.WebApp.Settings;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Settings;

/// <summary>Gespeicherte Einstellungen wirken zur Laufzeit in der WebApp (Issue #43).</summary>
public sealed class StoredSettingsConsumerTests
{
    private static readonly DateTime Changed = new(2026, 10, 1, 8, 0, 0, DateTimeKind.Utc);

    /// <summary>Katalogschlüssel mit Verbraucher in der WebApp; die übrigen verbraucht der Watcher (Shared-Tests).</summary>
    public static readonly string[] WebAppKeys =
    [
        "LedgerSettings:VerificationIntervalHours",
        "LedgerSettings:DigestIntervalMinutes",
        "MlSettings:AnomalyScoreThreshold",
        "EventFeed:PollIntervalMs",
        "EventFeed:BatchSize",
        "EventFeed:ReplayMax",
    ];

    private static Uri U(string path) => new(path, UriKind.Relative);

    private static string Effective(IServiceProvider sp, string key)
    {
        var ledger = sp.GetRequiredService<IOptionsMonitor<LedgerOptions>>().CurrentValue;
        var feed = sp.GetRequiredService<IOptionsMonitor<EventFeedOptions>>().CurrentValue;
        var ml = sp.GetRequiredService<IOptionsMonitor<MlOptions>>().CurrentValue;
        return key switch
        {
            "LedgerSettings:VerificationIntervalHours" => ledger.VerificationIntervalHours.ToString(CultureInfo.InvariantCulture),
            "LedgerSettings:DigestIntervalMinutes" => ledger.DigestIntervalMinutes.ToString(CultureInfo.InvariantCulture),
            "MlSettings:AnomalyScoreThreshold" => ml.AnomalyScoreThreshold.ToString(CultureInfo.InvariantCulture),
            "EventFeed:PollIntervalMs" => feed.PollIntervalMs.ToString(CultureInfo.InvariantCulture),
            "EventFeed:BatchSize" => feed.BatchSize.ToString(CultureInfo.InvariantCulture),
            "EventFeed:ReplayMax" => feed.ReplayMax.ToString(CultureInfo.InvariantCulture),
            _ => throw new ArgumentOutOfRangeException(nameof(key), key, "Kein Verbraucher in der WebApp."),
        };
    }

    [Theory]
    [InlineData("LedgerSettings:VerificationIntervalHours", "12")]
    [InlineData("LedgerSettings:DigestIntervalMinutes", "45")]
    [InlineData("MlSettings:AnomalyScoreThreshold", "0.9")]
    [InlineData("EventFeed:PollIntervalMs", "2500")]
    [InlineData("EventFeed:BatchSize", "50")]
    [InlineData("EventFeed:ReplayMax", "100")]
    public async Task Gespeicherter_Wert_wird_vom_Verbraucher_genutzt(string key, string value)
    {
        var store = new FakeSettingsStore();
        store.Rows[key] = new StoredSetting(value, "LAB\\anna", Changed);
        await using var app = SettingsTestApp.Create(store);
        using var client = app.CreateClient(); // startet den Host samt Aktualisierungsdienst

        Assert.Equal(value, Effective(app.Services, key));
    }

    [Theory]
    [InlineData("EventFeed:BatchSize", "5")]            // unter Minimum
    [InlineData("MlSettings:AnomalyScoreThreshold", "x")]
    public async Task Ungueltiger_gespeicherter_Wert_faellt_auf_die_Konfiguration_zurueck(string key, string value)
    {
        var store = new FakeSettingsStore();
        store.Rows[key] = new StoredSetting(value, "LAB\\anna", Changed);
        await using var app = SettingsTestApp.Create(store);
        using var client = app.CreateClient();

        Assert.True(SettingsCatalog.TryGet(key, out var definition));
        Assert.Equal(definition.Fallback, Effective(app.Services, key));
    }

    [Fact]
    public async Task Aenderung_ueber_die_Einstellungsseite_wirkt_sofort_ohne_Neustart()
    {
        var store = new FakeSettingsStore();
        await using var app = SettingsTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "anna");
        Assert.Equal("200", Effective(app.Services, "EventFeed:BatchSize"));

        using var response = await client.PutAsJsonAsync(U("/api/settings"),
            new { values = new Dictionary<string, string?> { ["EventFeed:BatchSize"] = "77" } });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("77", Effective(app.Services, "EventFeed:BatchSize"));
    }

    [Fact]
    public async Task Anzeigeparameter_liefern_den_wirksamen_Anomalie_Schwellwert()
    {
        var store = new FakeSettingsStore();
        store.Rows["MlSettings:AnomalyScoreThreshold"] = new StoredSetting("0.6", "LAB\\anna", Changed);
        await using var app = SettingsTestApp.Create(store);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(U("/api/events/display"));
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal(0.6, doc.RootElement.GetProperty("anomalyScoreThreshold").GetDouble());
    }

    [Fact]
    public void Jeder_Katalogschluessel_hat_einen_Verbraucher()
    {
        // Watcher-Schlüssel (CollectionEngine:*, EventLogScrubSettings:*) prüft WatcherStoredSettingsTests in Shared.Tests
        var watcher = SettingsCatalog.All.Select(d => d.Key)
            .Where(k => k.StartsWith("CollectionEngine:", StringComparison.Ordinal) || k.StartsWith("EventLogScrubSettings:", StringComparison.Ordinal));

        Assert.Equal(SettingsCatalog.All.Select(d => d.Key).Order(StringComparer.Ordinal), WebAppKeys.Concat(watcher).Order(StringComparer.Ordinal));
    }
}

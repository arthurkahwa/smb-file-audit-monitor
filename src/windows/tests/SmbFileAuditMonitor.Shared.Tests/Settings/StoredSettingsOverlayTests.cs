using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.Settings;
using SmbFileAuditMonitor.Shared.Tests.Ledger;

namespace SmbFileAuditMonitor.Shared.Tests.Settings;

/// <summary>Beispieloptionen für die Überlagerung.</summary>
public sealed class SampleFeedOptions
{
    public int PollIntervalMs { get; set; } = 1000;

    public int BatchSize { get; set; } = 200;

    public string Target { get; set; } = string.Empty;
}

/// <summary>Überlagerung von <c>IOptionsMonitor</c> und periodische Aktualisierung (Issue #43).</summary>
public sealed class StoredSettingsOverlayTests
{
    private readonly FakeStoredSettingsReader _reader = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 22, 8, 0, 0, TimeSpan.Zero));

    private ServiceProvider Build(Dictionary<string, string?>? config = null)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(config ?? []).Build();
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(_time);
        services.AddOptions<SampleFeedOptions>().Bind(configuration.GetSection("EventFeed"));
        services.AddStoredSettings(_ => _reader, _ => new CapturingSink().Logger(), TimeSpan.FromSeconds(30));
        services.AddStoredSettingsOverlay<SampleFeedOptions>("EventFeed");
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task Gespeicherter_Wert_ueberlagert_die_Konfiguration_ohne_Neustart()
    {
        using var sp = Build(new() { ["EventFeed:PollIntervalMs"] = "1500", ["EventFeed:BatchSize"] = "300" });
        var monitor = sp.GetRequiredService<IOptionsMonitor<SampleFeedOptions>>();
        Assert.Equal(1500, monitor.CurrentValue.PollIntervalMs);
        var notified = 0;
        using var registration = monitor.OnChange((_, _) => notified++);

        _reader.Rows["EventFeed:PollIntervalMs"] = "2500";
        await sp.GetRequiredService<StoredSettingsRefresher>().RefreshAsync(CancellationToken.None);

        Assert.Equal(2500, monitor.CurrentValue.PollIntervalMs);
        Assert.Equal(300, monitor.CurrentValue.BatchSize); // nicht gespeichert: Konfiguration gilt
        Assert.Equal(1, notified);
    }

    [Fact]
    public async Task Entfernter_Wert_faellt_auf_die_Konfiguration_zurueck()
    {
        using var sp = Build(new() { ["EventFeed:PollIntervalMs"] = "1500" });
        var monitor = sp.GetRequiredService<IOptionsMonitor<SampleFeedOptions>>();
        var refresher = sp.GetRequiredService<StoredSettingsRefresher>();
        _reader.Rows["EventFeed:PollIntervalMs"] = "2500";
        await refresher.RefreshAsync(CancellationToken.None);

        _reader.Rows.Clear();
        await refresher.RefreshAsync(CancellationToken.None);

        Assert.Equal(1500, monitor.CurrentValue.PollIntervalMs);
    }

    [Fact]
    public async Task Dienst_laedt_beim_Start_und_danach_im_Intervall()
    {
        using var sp = Build();
        var monitor = sp.GetRequiredService<IOptionsMonitor<SampleFeedOptions>>();
        var service = sp.GetServices<IHostedService>().OfType<StoredSettingsRefreshService>().Single();
        _reader.Rows["EventFeed:BatchSize"] = "100";

        await service.StartAsync(CancellationToken.None);
        Assert.Equal(100, monitor.CurrentValue.BatchSize); // erster Stand vor dem Start der übrigen Dienste

        _reader.Rows["EventFeed:BatchSize"] = "150";
        // ExecuteAsync läuft ab .NET 10 auf einem eigenen Thread: Zeit fortschreiben, bis der Takt greift
        await WaitUntilAsync(() => monitor.CurrentValue.BatchSize == 150, () => _time.Advance(TimeSpan.FromSeconds(30)));

        await service.StopAsync(CancellationToken.None);
        Assert.Equal(150, monitor.CurrentValue.BatchSize);
    }

    [Fact]
    public async Task Start_ohne_Datenbank_scheitert_nicht()
    {
        using var sp = Build();
        var service = sp.GetServices<IHostedService>().OfType<StoredSettingsRefreshService>().Single();
        _reader.Failure = new TimeoutException();

        await service.StartAsync(CancellationToken.None);
        await service.StopAsync(CancellationToken.None);

        Assert.Equal(200, sp.GetRequiredService<IOptionsMonitor<SampleFeedOptions>>().CurrentValue.BatchSize);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, Action step)
    {
        for (var i = 0; i < 200 && !condition(); i++)
        {
            step();
            await Task.Delay(10);
        }
    }
}

using System.Diagnostics;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Serilog.Events;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Settings;
using SmbFileAuditMonitor.Shared.Shares;
using SmbFileAuditMonitor.Shared.Tests.Ledger;
using SmbFileAuditMonitor.Shared.Watcher;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>
/// Dienst-Stopp über den echten Generic Host mit Fakes (#56): ein angeforderter Stopp endet zügig nach dem Leeren und
/// wird nie als Startfehler (FTL) protokolliert; FTL bleibt echten Startfehlern vorbehalten.
/// </summary>
public sealed class WatcherServiceStopTests : IDisposable
{
    private static readonly WatcherIdentity Identity =
        new(Guid.Parse("44444444-4444-4444-4444-444444444444"), "FS01", "Dateiserver 01", "1.0.0", null);

    private readonly CapturingSink _log = new();
    private readonly StoredSettingsSnapshot _stored = new();

    public void Dispose() => _stored.Dispose();

    /// <summary>Wie <c>WindowsServiceLifetime.StopAsync</c>: wirft, wenn die Host-Frist bereits abgelaufen ist.</summary>
    private sealed class ServiceLikeLifetime : IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        }
    }

    private sealed class HostInstance(WatcherHost host) : IWatcherInstance
    {
        public Task RunAsync(CancellationToken stoppingToken) => host.RunAsync(stoppingToken);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    /// <summary>Instanz, die den Abbruch für <paramref name="ignoreStopFor"/> ignoriert.</summary>
    private sealed class StubbornInstance(TimeSpan ignoreStopFor) : IWatcherInstance
    {
        private readonly TaskCompletionSource _running = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Running => _running.Task;

        public async Task RunAsync(CancellationToken stoppingToken)
        {
            _running.TrySetResult();
            try
            {
                await Task.Delay(Timeout.Infinite, stoppingToken);
            }
            catch (OperationCanceledException)
            {
            }
            await Task.Delay(ignoreStopFor, CancellationToken.None);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class FailingStartService : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken) => throw new InvalidOperationException("Start fehlgeschlagen");

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private IHost BuildHost(IWatcherInstance instance, TimeSpan shutdownTimeout, Action<IServiceCollection>? configure = null)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Paths:DataDirectory"] = @"C:\ProgramData\SmbFileAuditMonitor\Watcher",
        }).Build();
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());
        builder.Services.AddSingleton<IHostLifetime, ServiceLikeLifetime>();
        configure?.Invoke(builder.Services);
        builder.Services.AddSingleton(new WatcherSupervisor(instance, configuration, _stored,
            _ => throw new InvalidOperationException("kein Neuaufbau erwartet"), _log.Logger()));
        builder.Services.AddHostedService<WatcherWorker>();
        builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = shutdownTimeout);
        return builder.Build();
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
                Assert.Fail("Bedingung nicht erreicht.");
            await Task.Delay(5);
        }
    }

    private List<LogEvent> Events()
    {
        lock (_log.Events)
            return _log.Events.ToList();
    }

    [Fact]
    public async Task AngeforderterStopp_EndetZuegigNachDemLeeren_OhneFatalLog()
    {
        // Journal-Flush nach dem Leeren hängt (Zählen eines großen Security-Logs); Host-Frist wie im Dienst großzügig
        var registry = new FakeWatcherRegistry();
        registry.Rows.Add(new MonitoredShareRow(10, @"\\FS01\Finance", null, "Finance", true, false, true, null, null, false));
        var factory = new WatcherHostTests.FakeSessionFactory { BlockJournalFlushAfterRun = true };
        var watcher = new WatcherHost(registry, new StaticMapShareResolver([KeyValuePair.Create("Finance", @"D:\Shares\Finance")]),
            new WatcherHostTests.ThrowingClock(), factory, new WatcherHostTests.RecordingAuditMonitor(), Identity,
            new WatcherHostOptions { ShutdownStepTimeout = TimeSpan.FromMilliseconds(500) }, new CorrelatorOptions(),
            TimeProvider.System, _log.Logger());
        using var host = BuildHost(new HostInstance(watcher), TimeSpan.FromSeconds(30));

        var run = WatcherServiceRunner.RunAsync(host, _log.Logger());
        await WaitUntilAsync(() => factory.Sessions.Count == 1);
        factory.Sessions[0].GoLive();
        await WaitUntilAsync(() => factory.Sessions[0].Log.Contains("Scrub"));

        var watch = Stopwatch.StartNew();
        host.Services.GetRequiredService<IHostApplicationLifetime>().StopApplication();
        var finished = await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(10)));
        watch.Stop();

        Assert.Same(run, finished);
        Assert.Equal(0, await run);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"Stopp dauerte {watch.Elapsed}.");
        Assert.Contains("Dispose", factory.Sessions[0].Log);
        Assert.DoesNotContain(Events(), e => e.Level == LogEventLevel.Fatal);
    }

    [Fact]
    public async Task StoppUeberschreitetHostFrist_KeinStartfehler_SondernWarnung()
    {
        var instance = new StubbornInstance(TimeSpan.FromSeconds(2));
        using var host = BuildHost(instance, TimeSpan.FromMilliseconds(300));

        var run = WatcherServiceRunner.RunAsync(host, _log.Logger());
        await instance.Running;
        host.Services.GetRequiredService<IHostApplicationLifetime>().StopApplication();

        Assert.Equal(0, await run.WaitAsync(TimeSpan.FromSeconds(10)));
        var events = Events();
        Assert.DoesNotContain(events, e => e.Level == LogEventLevel.Fatal);
        Assert.Contains(events, e => e.Level == LogEventLevel.Warning
            && e.MessageTemplate.Text.Contains("Herunterfahren", StringComparison.Ordinal));
    }

    [Fact]
    public async Task EchterStartfehler_WirdAlsFatalProtokolliert()
    {
        using var host = BuildHost(new StubbornInstance(TimeSpan.Zero), TimeSpan.FromSeconds(5),
            services => services.AddHostedService<FailingStartService>());

        var code = await WatcherServiceRunner.RunAsync(host, _log.Logger()).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal(1, code);
        var fatal = Assert.Single(Events(), e => e.Level == LogEventLevel.Fatal);
        Assert.Contains("konnte nicht starten", fatal.MessageTemplate.Text, StringComparison.Ordinal);
    }
}

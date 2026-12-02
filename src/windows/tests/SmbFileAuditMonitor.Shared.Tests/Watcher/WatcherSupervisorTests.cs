using Microsoft.Extensions.Configuration;
using SmbFileAuditMonitor.Shared.Settings;
using SmbFileAuditMonitor.Shared.Tests.Ledger;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>Watcher übernimmt gespeicherte Einstellungen ohne Dienstneustart (Issue #43).</summary>
public sealed class WatcherSupervisorTests : IDisposable
{
    private readonly StoredSettingsSnapshot _stored = new();
    private readonly CapturingSink _log = new();
    private readonly List<FakeInstance> _built = [];

    public void Dispose() => _stored.Dispose();

    private sealed class FakeInstance(WatcherServiceSettings settings) : IWatcherInstance
    {
        private readonly TaskCompletionSource _running = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public WatcherServiceSettings Settings { get; } = settings;

        public bool Disposed { get; private set; }

        public Task Running => _running.Task;

        public void EndOnItsOwn() => _ended.TrySetResult();

        public async Task RunAsync(CancellationToken stoppingToken)
        {
            _running.TrySetResult();
            using var registration = stoppingToken.Register(() => _ended.TrySetResult());
            await _ended.Task; // geordnetes Herunterfahren beim Abbruch
        }

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }

    private static IConfiguration Configuration() => new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
    {
        ["Paths:DataDirectory"] = @"C:\ProgramData\SmbFileAuditMonitor\Watcher",
    }).Build();

    private WatcherSupervisor Create(out FakeInstance initial, Func<WatcherServiceSettings, IWatcherInstance>? build = null)
    {
        var configuration = Configuration();
        initial = new FakeInstance(WatcherServiceSettings.Load(configuration, _stored));
        _built.Add(initial);
        return new WatcherSupervisor(initial, configuration, _stored, build ?? (s =>
        {
            var next = new FakeInstance(s);
            _built.Add(next);
            return next;
        }), _log.Logger());
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        for (var i = 0; i < 400 && !condition(); i++)
            await Task.Delay(5);
        Assert.True(condition(), "Bedingung nicht rechtzeitig erfüllt.");
    }

    [Fact]
    public async Task Geaenderte_Engine_Einstellung_baut_den_Watcher_mit_neuen_Werten_neu_auf()
    {
        using var stop = new CancellationTokenSource();
        var sut = Create(out var initial);
        var run = sut.RunAsync(stop.Token);
        await initial.Running;

        _stored.Replace(new Dictionary<string, string> { ["CollectionEngine:CoalesceWindowMs"] = "900" });

        await WaitUntilAsync(() => _built.Count == 2 && _built[1].Running.IsCompleted);
        Assert.True(initial.Disposed); // erst nach geordnetem Ende freigegeben
        Assert.Equal(900, _built[1].Settings.CollectionEngine.CoalesceWindowMs);
        Assert.False(_built[1].Disposed);

        await stop.CancelAsync();
        await run;
        Assert.True(_built[1].Disposed);
    }

    [Fact]
    public async Task Aenderung_ohne_Watcher_Bezug_baut_nicht_neu_auf()
    {
        using var stop = new CancellationTokenSource();
        var sut = Create(out var initial);
        var run = sut.RunAsync(stop.Token);
        await initial.Running;

        _stored.Replace(new Dictionary<string, string> { ["EventFeed:BatchSize"] = "100" });
        await Task.Delay(50);

        Assert.Single(_built);
        await stop.CancelAsync();
        await run;
        Assert.True(initial.Disposed);
    }

    [Fact]
    public async Task Fehlgeschlagener_Neuaufbau_faellt_auf_die_statische_Konfiguration_zurueck()
    {
        using var stop = new CancellationTokenSource();
        var attempts = 0;
        var sut = Create(out var initial, s =>
        {
            if (++attempts == 1)
                throw new InvalidOperationException("Ungültige Watcher-Konfiguration");
            var next = new FakeInstance(s);
            _built.Add(next);
            return next;
        });
        var run = sut.RunAsync(stop.Token);
        await initial.Running;

        _stored.Replace(new Dictionary<string, string> { ["CollectionEngine:CoalesceWindowMs"] = "900" });

        await WaitUntilAsync(() => _built.Count == 2 && _built[1].Running.IsCompleted);
        Assert.Equal(750, _built[1].Settings.CollectionEngine.CoalesceWindowMs);
        Assert.Contains(_log.Events, e => e.Level == Serilog.Events.LogEventLevel.Error);

        await stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task Selbst_beendeter_Ablauf_beendet_den_Supervisor()
    {
        var sut = Create(out var initial);
        var run = sut.RunAsync(CancellationToken.None);
        await initial.Running;

        initial.EndOnItsOwn();
        await run;

        Assert.True(initial.Disposed);
        Assert.Single(_built);
    }
}

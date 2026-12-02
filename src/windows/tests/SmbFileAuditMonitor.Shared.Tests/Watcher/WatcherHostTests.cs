using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Shares;
using SmbFileAuditMonitor.Shared.Tests.Data;
using SmbFileAuditMonitor.Shared.Tests.Ledger;
using SmbFileAuditMonitor.Shared.Watcher;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.Shared.Tests.Watcher;

/// <summary>
/// Start-/Stopp-Reihenfolge des Watcher-Hosts mit Fakes (#42): Registrierung → Freigaben → Pipeline → Live-Abonnement →
/// Baseline → Reconciliation → Arm(); Herunterfahren leert erst die Pipeline, dann Journal und Coverage.
/// </summary>
public sealed class WatcherHostTests : IDisposable
{
    private static readonly WatcherIdentity Identity =
        new(Guid.Parse("33333333-3333-3333-3333-333333333333"), "FS01", "Dateiserver 01", "1.0.0", null);

    private readonly FakeWatcherRegistry _registry = new();
    private readonly FakeSessionFactory _factory = new();
    private readonly RecordingAuditMonitor _audit = new();
    private readonly CancellationTokenSource _stop = new();

    public WatcherHostTests()
    {
        _registry.Rows.Add(Row(10, "Finance"));
        _registry.Rows.Add(Row(11, "Projects"));
    }

    public void Dispose() => _stop.Dispose();

    private static MonitoredShareRow Row(int id, string name) =>
        new(id, $@"\\FS01\{name}", null, name, true, false, true, null, null, false);

    private static WatcherHostOptions FastOptions() => new()
    {
        HeartbeatInterval = TimeSpan.FromMilliseconds(20),
        MaintenanceInterval = TimeSpan.FromMilliseconds(10),
        ScrubInterval = TimeSpan.FromHours(1),
        SqlRetryInitialDelay = TimeSpan.FromMilliseconds(1),
        SqlRetryMaxDelay = TimeSpan.FromMilliseconds(5),
    };

    private WatcherHost Create(WatcherHostOptions? options = null, ThrowingClock? clock = null, Serilog.ILogger? logger = null)
    {
        var resolver = new StaticMapShareResolver([
            KeyValuePair.Create("Finance", @"D:\Shares\Finance"),
            KeyValuePair.Create("Projects", @"D:\Shares\Projects")]);
        return new WatcherHost(_registry, resolver, clock ?? new ThrowingClock(), _factory, _audit, Identity,
            options ?? FastOptions(), new CorrelatorOptions(), TimeProvider.System, logger);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMs = 5_000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
                Assert.Fail("Bedingung nicht erreicht.");
            await Task.Delay(5);
        }
    }

    [Fact]
    public async Task Start_ReconciliationErstNachLiveAbonnement_ArmDanach()
    {
        var host = Create();
        var run = host.RunAsync(_stop.Token);

        await WaitUntilAsync(() => _factory.Sessions.Count == 1 && _factory.Sessions[0].Log.Contains("Run"));
        var session = _factory.Sessions[0];
        await Task.Delay(50);
        Assert.DoesNotContain(session.Log, e => e.StartsWith("Reconcile", StringComparison.Ordinal));
        Assert.DoesNotContain(session.Log, e => e.StartsWith("Baseline", StringComparison.Ordinal));

        session.GoLive();
        await WaitUntilAsync(() => session.Log.Contains("Scrub"));

        var ordered = session.Log.Where(e => e is not ("FlushJournal" or "FlushCoverage" or "Health")).Take(8).ToList();
        Assert.Equal(
            ["Run", "Live", "Baseline:10", "Baseline:11", "Reconcile:10", "Reconcile:11", "Arm:10,11", "Scrub"], ordered);
        Assert.Equal(7, Assert.Single(_factory.Contexts).MonitoredServerId);
        Assert.Equal([10, 11], _factory.Contexts[0].Shares.Monitored.Select(s => s.ShareId));
        Assert.Equal(1, _audit.Started);
        Assert.Equal(WatcherHostState.Running, host.GetHealth().State);

        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task FehlgeschlageneReconciliation_FreigabeWirdNichtAlsAbgedecktGemeldet()
    {
        _factory.FailReconcileFor.Add(11);
        var host = Create();
        var run = host.RunAsync(_stop.Token);

        await WaitUntilAsync(() => _factory.Sessions.Count == 1);
        _factory.Sessions[0].GoLive();
        await WaitUntilAsync(() => _factory.Sessions[0].Log.Any(e => e.StartsWith("Arm", StringComparison.Ordinal)));

        Assert.Contains("Arm:10", _factory.Sessions[0].Log);
        Assert.Equal(1, host.GetHealth().FailedReconciliations);

        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task Stopp_LeertErstPipeline_DannJournalUndCoverage_DannFreigabe()
    {
        var host = Create();
        var run = host.RunAsync(_stop.Token);
        await WaitUntilAsync(() => _factory.Sessions.Count == 1);
        var session = _factory.Sessions[0];
        session.GoLive();
        await WaitUntilAsync(() => session.Log.Contains("Scrub"));
        session.Log.Clear();

        await _stop.CancelAsync();
        await run;

        var log = session.Log.Where(e => e is not "Health").ToList();
        var stopped = log.IndexOf("RunEnded");
        Assert.True(stopped >= 0, string.Join(",", log));
        Assert.Equal(["RunEnded", "FlushJournal", "FlushCoverage", "Dispose"], log.Skip(stopped).ToList());
        Assert.Equal(WatcherHostState.Stopped, host.GetHealth().State);
    }

    [Fact]
    public async Task Stopp_HaengendesJournalNachDemLeeren_EndetTrotzdemZuegig()
    {
        // #56: Lückenprüfung im Security-Log (Zählen per EventLogReader) kann auf einem DC lange dauern; nach dem Leeren
        // darf sie den Stopp nicht bis zum Ablauf der Host-Frist aufhalten
        _factory.BlockJournalFlushAfterRun = true;
        var host = Create();
        var run = host.RunAsync(_stop.Token);
        await WaitUntilAsync(() => _factory.Sessions.Count == 1);
        var session = _factory.Sessions[0];
        session.GoLive();
        await WaitUntilAsync(() => session.Log.Contains("Scrub"));

        await _stop.CancelAsync();
        var finished = await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(10)));

        Assert.Same(run, finished);
        await run;
        Assert.Contains("FlushCoverage", session.Log);
        Assert.Contains("Dispose", session.Log);
        Assert.Equal(WatcherHostState.Stopped, host.GetHealth().State);
    }

    [Fact]
    public async Task SqlZunaechstNichtErreichbar_RegistrierungMitBackoffWiederholt()
    {
        _registry.FailRegistrations = 2;
        var host = Create();
        var run = host.RunAsync(_stop.Token);

        await WaitUntilAsync(() => _factory.Sessions.Count == 1);

        Assert.Equal(3, _registry.RegisterAttempts);
        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task RegistrierungScheitertMitSqlFehler_LogNenntNummerUndHinweis_OhneMeldungstext()
    {
        var sink = new CapturingSink();
        _registry.FailRegistrations = 1;
        _registry.RegistrationError = () => new FakeSqlException(1934, 1, 16, "usp_Watcher_Register");
        var host = Create(logger: sink.Logger());
        var run = host.RunAsync(_stop.Token);

        await WaitUntilAsync(() => _factory.Sessions.Count == 1);
        await _stop.CancelAsync();
        await run;

        var text = Assert.Single(Rendered(sink), t => t.StartsWith("\"Registrierung\" fehlgeschlagen", StringComparison.Ordinal));
        Assert.Contains("SQL-Fehler 1934", text, StringComparison.Ordinal);
        Assert.Contains("Status 1", text, StringComparison.Ordinal);
        Assert.Contains("Klasse 16", text, StringComparison.Ordinal);
        Assert.Contains("usp_Watcher_Register", text, StringComparison.Ordinal);
        Assert.Contains(SqlErrorDescription.Hint(1934)!, text, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task HeartbeatScheitertMitSqlFehler_LogNenntNummer()
    {
        var sink = new CapturingSink();
        _registry.HeartbeatError = new FakeSqlException(50002, 1, 16, "usp_Watcher_Heartbeat");
        var host = Create(logger: sink.Logger());
        var run = host.RunAsync(_stop.Token);

        await WaitUntilAsync(() => Rendered(sink).Any(t => t.StartsWith("Heartbeat fehlgeschlagen", StringComparison.Ordinal)));
        await _stop.CancelAsync();
        await run;

        var text = Rendered(sink).First(t => t.StartsWith("Heartbeat fehlgeschlagen", StringComparison.Ordinal));
        Assert.Contains("SQL-Fehler 50002", text, StringComparison.Ordinal);
        Assert.Contains("usp_Watcher_Heartbeat", text, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", text, StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> Rendered(CapturingSink sink)
    {
        lock (sink.Events)
            return sink.Events.Select(e => e.RenderMessage(System.Globalization.CultureInfo.InvariantCulture)).ToList();
    }

    [Fact]
    public async Task DeaktivierterServer_NurHeartbeat_BisFreigegeben()
    {
        _registry.Registration = new WatcherRegistration(7, false);
        _registry.EnabledOnHeartbeat = false;
        var host = Create();
        var run = host.RunAsync(_stop.Token);

        await WaitUntilAsync(() => { lock (_registry.Beats) return _registry.Beats.Count >= 3; });
        Assert.Empty(_factory.Sessions);
        Assert.Equal(WatcherHostState.Disabled, host.GetHealth().State);

        _registry.EnabledOnHeartbeat = true;
        await WaitUntilAsync(() => _factory.Sessions.Count == 1);

        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task DeaktivierungImBetrieb_BeendetDieErfassung()
    {
        var host = Create();
        var run = host.RunAsync(_stop.Token);
        await WaitUntilAsync(() => _factory.Sessions.Count == 1);
        var session = _factory.Sessions[0];
        session.GoLive();
        await WaitUntilAsync(() => session.Log.Contains("Scrub"));

        _registry.EnabledOnHeartbeat = false;
        await WaitUntilAsync(() => session.Log.Contains("Dispose"));
        Assert.Contains("RunEnded", session.Log);
        Assert.Single(_factory.Sessions);

        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task Heartbeat_MeldetZeitpunktDesLetztenScrubs()
    {
        var host = Create();
        var run = host.RunAsync(_stop.Token);
        await WaitUntilAsync(() => _factory.Sessions.Count == 1);
        _factory.Sessions[0].GoLive();

        await WaitUntilAsync(() => { lock (_registry.Beats) return _registry.Beats.Any(b => b.ScrubOn is not null); });
        Assert.NotNull(host.GetHealth().LastScrubOn);

        await _stop.CancelAsync();
        await run;
    }

    [Fact]
    public async Task UhrabweichungZuGross_ErweitertKorrelationsfenster()
    {
        var clock = new ThrowingClock { Offset = TimeSpan.FromSeconds(-10) };
        var host = Create(clock: clock);
        var run = host.RunAsync(_stop.Token);

        await WaitUntilAsync(() => _factory.Contexts.Count == 1);
        Assert.True(_factory.Contexts[0].Correlator.CorrelationWindowMs >= 12_000);

        await _stop.CancelAsync();
        await run;
    }

    // ------------------------------------------------------------------ Fakes

    internal sealed class ThrowingClock : IServerClock
    {
        public TimeSpan Offset { get; init; }

        public Task<DateTime> GetUtcNowAsync(CancellationToken ct) => Task.FromResult(DateTime.UtcNow + Offset);
    }

    internal sealed class RecordingAuditMonitor : IAuditConfigMonitor
    {
        private int _started;

        public int Started => Volatile.Read(ref _started);

        public async Task RunAsync(Func<IReadOnlyList<MonitoredShareConfig>> shares, CancellationToken ct)
        {
            Interlocked.Increment(ref _started);
            await Task.Delay(Timeout.Infinite, ct);
        }
    }

    internal sealed class FakeSessionFactory : ICaptureSessionFactory
    {
        public List<FakeSession> Sessions { get; } = [];
        public List<CaptureSessionContext> Contexts { get; } = [];
        public HashSet<int> FailReconcileFor { get; } = [];
        public bool BlockJournalFlushAfterRun { get; set; }

        public ICaptureSession Create(CaptureSessionContext context)
        {
            var session = new FakeSession(FailReconcileFor) { BlockJournalFlushAfterRun = BlockJournalFlushAfterRun };
            lock (Sessions)
            {
                Contexts.Add(context);
                Sessions.Add(session);
            }
            return session;
        }
    }

    internal sealed class FakeSession(HashSet<int> failReconcile) : ICaptureSession
    {
        private readonly TaskCompletionSource _live = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public SynchronizedLog Log { get; } = new();

        /// <summary>Journal-Flush nach dem Leeren blockiert bis zum Abbruch (wie das Zählen eines großen Security-Logs).</summary>
        public bool BlockJournalFlushAfterRun { get; init; }

        public void GoLive() => _live.TrySetResult();

        public async Task<PipelineShutdownReport> RunAsync(CancellationToken stoppingToken)
        {
            Log.Add("Run");
            try
            {
                await Task.Delay(Timeout.Infinite, stoppingToken);
            }
            catch (OperationCanceledException)
            {
            }
            Log.Add("RunEnded");
            return new PipelineShutdownReport(true, 0, 0, 0, 0);
        }

        public async Task WhenLiveAsync(CancellationToken ct)
        {
            await _live.Task.WaitAsync(ct);
            Log.Add("Live");
        }

        public PipelineStatus GetStatus() => new(0, 0, 0, false, false, 0, 0, 0, 0, 0, 0, 0, null, null);

        public void Baseline(MonitoredShareConfig share, CancellationToken ct) => Log.Add($"Baseline:{share.ShareId}");

        public Task<bool> ReconcileAsync(MonitoredShareConfig share, CancellationToken ct)
        {
            Log.Add($"Reconcile:{share.ShareId}");
            return Task.FromResult(!failReconcile.Contains(share.ShareId));
        }

        public void ArmCoverage(IReadOnlyCollection<int> coveredShareIds) => Log.Add("Arm:" + string.Join(",", coveredShareIds));

        public void ReportPipelineHealth(bool healthy) => Log.Add("Health");

        public Task FlushCoverageAsync(CancellationToken ct)
        {
            Log.Add("FlushCoverage");
            return Task.CompletedTask;
        }

        public async Task FlushJournalAsync(CancellationToken ct)
        {
            Log.Add("FlushJournal");
            if (BlockJournalFlushAfterRun && Log.Contains("RunEnded"))
                await Task.Delay(Timeout.Infinite, ct);
        }

        public Task<ScrubResult> ScrubAsync(ScrubTrigger trigger, CancellationToken ct)
        {
            Log.Add("Scrub");
            return Task.FromResult(new ScrubResult(ScrubOutcome.ReportOnly, ClearSkipReason.ClearDisabled, 0, 0, 0));
        }

        public ValueTask DisposeAsync()
        {
            Log.Add("Dispose");
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>Thread-sichere Ereignisliste für Reihenfolgeprüfungen.</summary>
    internal sealed class SynchronizedLog : IEnumerable<string>
    {
        private readonly List<string> _items = [];

        public void Add(string item)
        {
            lock (_items)
                _items.Add(item);
        }

        public void Clear()
        {
            lock (_items)
                _items.Clear();
        }

        public bool Contains(string item)
        {
            lock (_items)
                return _items.Contains(item);
        }

        public IEnumerator<string> GetEnumerator()
        {
            lock (_items)
                return _items.ToList().GetEnumerator();
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}

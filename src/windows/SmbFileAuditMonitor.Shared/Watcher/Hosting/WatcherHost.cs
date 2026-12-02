using SmbFileAuditMonitor.Shared.Data;
using Serilog;
using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Shares;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>
/// Plattformneutraler Ablauf des Watcher-Dienstes (Spec Component 3 Architektur 0–7, 3b.6, 3b.11, 7.2):
/// <list type="number">
/// <item>Registrierung mit Backoff (1 s, 2 s, 4 s … 30 s), dann Uhrabweichung prüfen (erweitert ggf. das Korrelationsfenster).</item>
/// <item>Heartbeat im Intervall; ist der Server deaktiviert, nur Heartbeat und keine Erfassung.</item>
/// <item>Freigaben laden und auflösen, Sitzung erzeugen, Pipeline starten, SACL-/Policy-Prüfung starten.</item>
/// <item>Erst nach aktivem Live-Abonnement: Baseline je Freigabe, Reconciliation je Freigabe, danach <c>Arm()</c> und ein Scrub-Lauf.</item>
/// <item>Wartung im Takt: Gesundheit an die Coverage, Coverage und Journal fortschreiben, geplanter Scrub.</item>
/// <item>Herunterfahren: Pipeline geordnet leeren (Channel und Spool, mit Frist), danach Journal und Coverage schreiben.</item>
/// </list>
/// Logs enthalten nur Ids, Zähler, Typnamen und SQL-Fehlerangaben (Nummer, Status, Klasse, Prozedur) – nie Meldungstexte, Identitäten oder Pfade.
/// </summary>
public sealed class WatcherHost
{
    private readonly IWatcherRegistry _registry;
    private readonly ShareConfigLoader _shares;
    private readonly ClockSkewChecker _skew;
    private readonly ICaptureSessionFactory _factory;
    private readonly IAuditConfigMonitor _audit;
    private readonly WatcherIdentity _identity;
    private readonly WatcherHostOptions _options;
    private readonly CorrelatorOptions _correlator;
    private readonly TimeProvider _clock;
    private readonly ILogger _log;
    private readonly Lock _lock = new();

    private volatile bool _enabled;
    private WatcherHostState _state = WatcherHostState.Starting;
    private int? _serverId;
    private int _monitoredShares;
    private int _failedReconciliations;
    private DateTime? _lastHeartbeatOn;
    private DateTime? _lastScrubOn;
    private ICaptureSession? _session;

    /// <summary>Erzeugt den Host.</summary>
    public WatcherHost(
        IWatcherRegistry registry,
        IShareResolver resolver,
        IServerClock serverClock,
        ICaptureSessionFactory factory,
        IAuditConfigMonitor audit,
        WatcherIdentity identity,
        WatcherHostOptions options,
        CorrelatorOptions correlator,
        TimeProvider clock,
        ILogger? logger = null,
        ClockSkewOptions? skew = null)
    {
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        ArgumentNullException.ThrowIfNull(resolver);
        ArgumentNullException.ThrowIfNull(serverClock);
        _factory = factory ?? throw new ArgumentNullException(nameof(factory));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _identity = identity ?? throw new ArgumentNullException(nameof(identity));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _options.Validate();
        _correlator = correlator ?? throw new ArgumentNullException(nameof(correlator));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _log = logger ?? Serilog.Core.Logger.None;
        _shares = new ShareConfigLoader(registry, resolver);
        _skew = new ClockSkewChecker(serverClock, clock, skew ?? new ClockSkewOptions());
    }

    /// <summary>Aktueller Gesundheits- und Statusstand.</summary>
    public WatcherHealth GetHealth()
    {
        lock (_lock)
            return new WatcherHealth(_state, _serverId, _monitoredShares, _failedReconciliations, _lastHeartbeatOn,
                _lastScrubOn, _session?.GetStatus());
    }

    /// <summary>Läuft bis zum Abbruch und fährt dann geordnet herunter.</summary>
    public async Task RunAsync(CancellationToken stoppingToken)
    {
        try
        {
            var registration = await RetrySqlAsync("Registrierung",
                ct => new WatcherRegistrar(_registry).RegisterAsync(_identity, ct), stoppingToken).ConfigureAwait(false);
            lock (_lock)
                _serverId = registration.MonitoredServerId;
            _enabled = registration.IsEnabled;
            _log.Information("Watcher registriert als Server {MonitoredServerId} (aktiviert: {IsEnabled}).",
                registration.MonitoredServerId, registration.IsEnabled);

            var correlator = await CheckClockSkewAsync(stoppingToken).ConfigureAwait(false);

            using var heartbeatStop = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            var heartbeat = HeartbeatLoopAsync(heartbeatStop.Token);
            try
            {
                while (!stoppingToken.IsCancellationRequested)
                {
                    if (!_enabled)
                    {
                        SetState(WatcherHostState.Disabled);
                        await Task.Delay(_options.HeartbeatInterval, _clock, stoppingToken).ConfigureAwait(false);
                        continue;
                    }
                    await RunSessionAsync(registration.MonitoredServerId, correlator, stoppingToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                // Herunterfahren
            }
            finally
            {
                await heartbeatStop.CancelAsync().ConfigureAwait(false);
                await SwallowWithin(heartbeat).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Abbruch vor Abschluss der Registrierung
        }
        finally
        {
            SetState(WatcherHostState.Stopped);
            _log.Information("Watcher beendet.");
        }
    }

    private async Task RunSessionAsync(int serverId, CorrelatorOptions correlator, CancellationToken stoppingToken)
    {
        var shares = await RetrySqlAsync("Freigaben laden",
            ct => _shares.LoadAsync(_identity.InstanceId, ct), stoppingToken).ConfigureAwait(false);
        foreach (var share in shares.Shares.Where(s => s.IsEnabled && s.Unresolved))
            _log.Warning("Freigabe {ShareId} ist nicht auflösbar und wird nicht überwacht.", share.ShareId);

        var session = _factory.Create(new CaptureSessionContext(serverId, _identity.MachineName, shares, correlator));
        lock (_lock)
        {
            _session = session;
            _monitoredShares = shares.Monitored.Count;
            _failedReconciliations = 0;
            _state = WatcherHostState.Reconciling;
        }

        using var sessionStop = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var token = sessionStop.Token;
        var pipeline = session.RunAsync(token);
        var audit = _audit.RunAsync(() => shares.Shares, token);
        try
        {
            var live = session.WhenLiveAsync(token);
            if (await Task.WhenAny(live, pipeline).ConfigureAwait(false) != live)
            {
                _log.Error("Pipeline endete vor Aktivierung der Live-Abonnements.");
                return;
            }
            await live.ConfigureAwait(false);
            _log.Information("Live-Abonnements aktiv; Abgleich der Ausfallzeit beginnt.");

            foreach (var share in shares.Monitored)
                await Task.Run(() => session.Baseline(share, token), token).ConfigureAwait(false);

            var covered = new List<int>();
            foreach (var share in shares.Monitored)
            {
                if (await ReconcileAsync(session, share, token).ConfigureAwait(false))
                    covered.Add(share.ShareId);
                else
                    lock (_lock)
                        _failedReconciliations++;
            }
            session.ArmCoverage(covered);
            SetState(WatcherHostState.Running);
            _log.Information("Erfassung läuft: {Covered} von {Total} Freigaben vollständig abgeglichen.", covered.Count, shares.Monitored.Count);

            // Spec: Scrub zusätzlich unmittelbar nach der Reconciliation
            await ScrubAsync(session, token).ConfigureAwait(false);
            await MaintenanceLoopAsync(session, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // Herunterfahren oder Deaktivierung
        }
        finally
        {
            SetState(WatcherHostState.Stopping);
            await sessionStop.CancelAsync().ConfigureAwait(false);
            await StopSessionAsync(session, pipeline, audit).ConfigureAwait(false);
            lock (_lock)
                _session = null;
        }
    }

    private async Task<bool> ReconcileAsync(ICaptureSession session, MonitoredShareConfig share, CancellationToken ct)
    {
        try
        {
            var ok = await session.ReconcileAsync(share, ct).ConfigureAwait(false);
            if (!ok)
                _log.Warning("Reconciliation der Freigabe {ShareId} unvollständig; Coverage bleibt stehen.", share.ShareId);
            return ok;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.Error("Reconciliation der Freigabe {ShareId} fehlgeschlagen ({Error}).", share.ShareId, SqlErrorDescription.Describe(ex));
            return false;
        }
    }

    private async Task MaintenanceLoopAsync(ICaptureSession session, CancellationToken ct)
    {
        var nextScrub = _clock.GetUtcNow() + _options.ScrubInterval;
        while (true)
        {
            await Task.Delay(_options.MaintenanceInterval, _clock, ct).ConfigureAwait(false);
            if (!_enabled)
            {
                _log.Warning("Server in der Datenbank deaktiviert; Erfassung wird beendet.");
                return;
            }

            var status = session.GetStatus();
            session.ReportPipelineHealth(!status.IsCapturePaused && !status.IsSpoolAboveHighWaterMark);
            await TryAsync("Coverage", session.FlushCoverageAsync, ct).ConfigureAwait(false);
            await TryAsync("Scrub-Journal", session.FlushJournalAsync, ct).ConfigureAwait(false);

            if (_clock.GetUtcNow() >= nextScrub)
            {
                await ScrubAsync(session, ct).ConfigureAwait(false);
                nextScrub = _clock.GetUtcNow() + _options.ScrubInterval;
            }
        }
    }

    private async Task ScrubAsync(ICaptureSession session, CancellationToken ct)
    {
        try
        {
            // Erst das Journal schreiben, damit der Lauf den aktuellen Stand sieht
            await session.FlushJournalAsync(ct).ConfigureAwait(false);
            var result = await session.ScrubAsync(ScrubTrigger.Scheduled, ct).ConfigureAwait(false);
            if (result.Outcome != ScrubOutcome.Disabled)
            {
                lock (_lock)
                    _lastScrubOn = _clock.GetUtcNow().UtcDateTime;
            }
            _log.Information("Scrub-Lauf: {Outcome} ({SkipReason}), geprüft {Processed}, bereinigt {Scrubbed}, Wasserzeichen {Watermark}.",
                result.Outcome, result.SkipReason, result.Processed, result.Scrubbed, result.Watermark);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.Error("Scrub-Lauf fehlgeschlagen ({Error}).", SqlErrorDescription.Describe(ex));
        }
    }

    private async Task StopSessionAsync(ICaptureSession session, Task<Pipeline.PipelineShutdownReport> pipeline, Task audit)
    {
        try
        {
            var report = await pipeline.ConfigureAwait(false);
            if (report.CompletedWithinDeadline)
                _log.Information("Pipeline geordnet beendet; Channel und Spool geleert.");
            else
                _log.Warning("Frist beim Herunterfahren überschritten: Channel {Channel}, Rückstau {Backlog}, Spool {Spool} (Spool bleibt durabel).",
                    report.ChannelRemaining, report.BacklogRemaining, report.SpoolRemaining);
        }
        catch (Exception ex)
        {
            _log.Error("Pipeline mit Fehler beendet ({Error}).", SqlErrorDescription.Describe(ex));
        }
        await SwallowWithin(audit).ConfigureAwait(false);

        // Nach dem Leeren: was beim Herunterfahren gespoolt wurde, gehört noch ins Journal; Coverage festhalten. Jeder
        // Schritt hat eine eigene Frist (#56): das Bestätigen von Lücken zählt das Security-Log und kann auf einem DC
        // lange dauern; ohne Frist hielt es den Stopp bis zum Ablauf der Host-Frist auf
        await FlushOnShutdownAsync("Scrub-Journal", session.FlushJournalAsync).ConfigureAwait(false);
        await FlushOnShutdownAsync("Coverage", session.FlushCoverageAsync).ConfigureAwait(false);
        try
        {
            await session.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _log.Error("Freigabe der Sitzung fehlgeschlagen ({Error}).", SqlErrorDescription.Describe(ex));
        }
    }

    private async Task HeartbeatLoopAsync(CancellationToken ct)
    {
        var reporter = new HeartbeatReporter(_registry, _identity);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                DateTime? scrub;
                lock (_lock)
                    scrub = _lastScrubOn;
                var enabled = await reporter.BeatAsync(scrub, ct).ConfigureAwait(false);
                if (enabled != _enabled)
                    _log.Information("Aktivierung des Servers geändert: {IsEnabled}.", enabled);
                _enabled = enabled;
                var health = GetHealth();
                lock (_lock)
                    _lastHeartbeatOn = _clock.GetUtcNow().UtcDateTime;
                _log.Information(
                    "Heartbeat: {State}, Freigaben {Shares}, Spool {SpoolDepth}, Rückstau {Backlog}, pausiert {Paused}, Quellenfehler {SourceFaults}.",
                    health.State, health.MonitoredShares, health.Pipeline?.SpoolDepth ?? 0, health.Pipeline?.Backlog ?? 0,
                    health.Pipeline?.IsCapturePaused ?? false, health.Pipeline?.SourceFaults ?? 0);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _log.Warning("Heartbeat fehlgeschlagen ({Error}).", SqlErrorDescription.Describe(ex));
            }

            try
            {
                await Task.Delay(_options.HeartbeatInterval, _clock, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private async Task<CorrelatorOptions> CheckClockSkewAsync(CancellationToken ct)
    {
        try
        {
            var result = await _skew.CheckAsync(ct).ConfigureAwait(false);
            if (result.Warning is not null)
                _log.Warning("{Warning}", result.Warning);
            return result.Widen(_correlator);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.Warning("Uhrabweichung nicht prüfbar ({Error}); Standardfenster bleibt.", SqlErrorDescription.Describe(ex));
            return _correlator;
        }
    }

    /// <summary>Wiederholt eine SQL-Operation mit exponentiellem Backoff, bis sie gelingt oder abgebrochen wird.</summary>
    private async Task<T> RetrySqlAsync<T>(string what, Func<CancellationToken, Task<T>> action, CancellationToken ct)
    {
        var delay = _options.SqlRetryInitialDelay;
        while (true)
        {
            try
            {
                return await action(ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                _log.Warning("{Operation} fehlgeschlagen ({Error}); neuer Versuch in {DelayMs} ms.",
                    what, SqlErrorDescription.Describe(ex), (int)delay.TotalMilliseconds);
            }
            await Task.Delay(delay, _clock, ct).ConfigureAwait(false);
            delay = delay * 2 > _options.SqlRetryMaxDelay ? _options.SqlRetryMaxDelay : delay * 2;
        }
    }

    private async Task TryAsync(string what, Func<CancellationToken, Task> action, CancellationToken ct)
    {
        try
        {
            await action(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log.Warning("{Operation} nicht fortgeschrieben ({Error}); neuer Versuch im nächsten Takt.", what, SqlErrorDescription.Describe(ex));
        }
    }

    /// <summary>Schreibt beim Herunterfahren fort, höchstens bis <see cref="WatcherHostOptions.ShutdownStepTimeout"/>.</summary>
    private async Task FlushOnShutdownAsync(string what, Func<CancellationToken, Task> action)
    {
        using var deadline = new CancellationTokenSource(_options.ShutdownStepTimeout, _clock);
        try
        {
            await action(deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        {
            _log.Warning("{Operation} beim Herunterfahren nicht innerhalb von {TimeoutMs} ms fortgeschrieben; offene Einträge bleiben offen.",
                what, (int)_options.ShutdownStepTimeout.TotalMilliseconds);
        }
        catch (Exception ex)
        {
            _log.Warning("{Operation} beim Herunterfahren nicht fortgeschrieben ({Error}).", what, SqlErrorDescription.Describe(ex));
        }
    }

    /// <summary>Wartet auf einen bereits abgebrochenen Hintergrundablauf, höchstens bis zur Schrittfrist.</summary>
    private async Task SwallowWithin(Task task)
    {
        try
        {
            await task.WaitAsync(_options.ShutdownStepTimeout, _clock).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            _log.Warning("Hintergrundablauf endete nicht innerhalb von {TimeoutMs} ms nach dem Abbruch; Herunterfahren wird fortgesetzt.",
                (int)_options.ShutdownStepTimeout.TotalMilliseconds);
        }
        catch (Exception ex)
        {
            // Abbruch-Fehler: nicht alle Ausnahmen wurden bis hierher protokollicht.
            _log.Warning(ex, "Unerwartete Ausnahme beim Herunterfahren; Hintergrundablauf möglicherweise nicht geschlossen.");
        }
    }

    private void SetState(WatcherHostState state)
    {
        lock (_lock)
            _state = state;
    }
}

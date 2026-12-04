using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Models;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Sources;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Telemetry;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>
/// Plattformadapter der Erfassung. Unter Windows <c>FileSystemWatcher</c>, <c>EventLogWatcher</c>, <c>EventLogReader</c>,
/// <c>wevtutil</c> und <c>GetLongPathName</c>; in Tests Fakes. Quellen melden ihr Live-Abonnement an <see cref="ISourceStartObserver"/>.
/// </summary>
public interface ICapturePlatform
{
    /// <summary>FSW-Quelle für eine Freigabewurzel.</summary>
    IRawFsEventSource CreateFileSystemSource(string rootPath, IFsOverflowObserver overflow, ISourceStartObserver started, string key);

    /// <summary>Abonnement auf das lokale Security-Log (4656/4660/4663/4670).</summary>
    ISecurityEventSource CreateSecuritySource(ISecurityEventObserver observer, ISourceStartObserver started, string key);

    /// <summary>Rückwärtslesen des Security-Logs für die Reconciliation.</summary>
    ISecurityLogBackfillSource CreateBackfillSource();

    /// <summary>Sonde zur Bestätigung von RecordId-Lücken; <c>null</c> ohne Sonde.</summary>
    IRecordRangeProbe? CreateRecordRangeProbe();

    /// <summary>Zähler für Dateisystem-Ereignisse je RecordId-Bereich (Scrub-Journal); <c>null</c>: Lücken bleiben offen.</summary>
    IFileSystemRecordCounter? FileSystemRecordCounter { get; }

    /// <summary>Auflösung von 8.3-Kurznamen; <c>null</c> ohne Auflösung.</summary>
    ILongPathResolver? LongPathResolver { get; }

    /// <summary>Existenzprüfung für den Coalescer.</summary>
    IPathExistence PathExistence { get; }

    /// <summary>Datei-IDs als Beweis für ein Verschieben innerhalb einer Freigabe (#49); <c>null</c>: nie zusammenführen.</summary>
    IFileIdentityProvider? FileIdentityProvider => null;

    /// <summary>Verzeichnislauf für Baseline, Rescan und Reconciliation.</summary>
    IDirectoryScanner DirectoryScanner { get; }

    /// <summary>Wartung des lokalen Security-Logs (Scrubber).</summary>
    IEventLogMaintenance EventLogMaintenance { get; }
}

/// <summary>Langlebige Bausteine, die alle Sitzungen eines Prozesses teilen (Spool, Speicher, SQL-Adapter, Optionen).</summary>
public sealed class CaptureServices
{
    /// <summary>Plattformadapter.</summary>
    public required ICapturePlatform Platform { get; init; }

    /// <summary>Durabler Spool.</summary>
    public required IDurableSpool Spool { get; init; }

    /// <summary>Drain des Spools in die Ledger-DB.</summary>
    public required SpoolDrainer Drainer { get; init; }

    /// <summary>Pseudonymisierung und EventKey.</summary>
    public required AuditEventPseudonymizer Pseudonymizer { get; init; }

    /// <summary>Baseline-Manifeste.</summary>
    public required IBaselineStore Baselines { get; init; }

    /// <summary>Coverage-Watermark.</summary>
    public required ICoverageStore Coverage { get; init; }

    /// <summary>Protokoll der Reconciliation-Läufe.</summary>
    public required IReconciliationRunRecorder RunRecorder { get; init; }

    /// <summary>Dateihash für Manifeste.</summary>
    public required IFileHasher Hasher { get; init; }

    /// <summary>Scrub-Journal (Leseseite für den Scrubber).</summary>
    public required IScrubJournal Journal { get; init; }

    /// <summary>Scrub-Journal (Schreibseite für den Erzeuger).</summary>
    public required IScrubJournalWriter JournalWriter { get; init; }

    /// <summary>Ledger-Bestätigung der EventKeys.</summary>
    public required ILedgerConfirmer LedgerConfirmer { get; init; }

    /// <summary>Protokoll der Scrub-Läufe.</summary>
    public required IScrubRecorder ScrubRecorder { get; init; }

    /// <summary>Alarme des Scrubbers.</summary>
    public required IScrubAlertSink ScrubAlerts { get; init; }

    /// <summary>Zeitquelle.</summary>
    public required TimeProvider Clock { get; init; }

    /// <summary>Pipeline-Optionen.</summary>
    public CollectionPipelineOptions Pipeline { get; init; } = new();

    /// <summary>Coalescer-Optionen.</summary>
    public CoalescerOptions Coalescer { get; init; } = new();

    /// <summary>Reconciliation-Optionen.</summary>
    public ReconciliationOptions Reconciliation { get; init; } = new();

    /// <summary>Scrubber-Optionen.</summary>
    public ScrubOptions Scrub { get; init; } = new();

    /// <summary>
    /// Metriken aus Spec Component 8.2 (#54); gesetzt, umhüllt jede Sitzung Coalescer, Korrelator und Spool-Beobachter (#58)
    /// mit den Metered-Dekoratoren und meldet Kanal- und Spool-Füllstand. <c>null</c>: keine Metriken.
    /// </summary>
    public AuditMetrics? Metrics { get; init; }

    /// <summary>Karenzzeit, nach der ein beobachteter Log-Stand als verarbeitet gilt (Coverage).</summary>
    public TimeSpan CoverageLag { get; init; } = TimeSpan.FromSeconds(30);
}

/// <summary>Verdrahtet je Sitzung die Erfassungsbausteine (DI-Verdrahtung des Watchers, #42).</summary>
public sealed class CaptureSessionFactory(CaptureServices services) : ICaptureSessionFactory
{
    private readonly CaptureServices _services = services ?? throw new ArgumentNullException(nameof(services));

    /// <inheritdoc />
    public ICaptureSession Create(CaptureSessionContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return new CaptureSession(_services, context);
    }
}

/// <summary>
/// Eine Erfassungssitzung: Quellen je überwachter Freigabe und Security-Log, Pipeline mit Recovery, Reconciliation über
/// die Pipeline als Senke, Coverage-Führung, Journal-Erzeuger und Scrubber.
/// </summary>
internal sealed class CaptureSession : ICaptureSession, ISourceStartObserver, ILiveBoundarySource
{
    private const string SecurityKey = "security";

    private readonly CaptureServices _services;
    private readonly CaptureSessionContext _context;
    private readonly PathNormalizer _normalizer;
    private readonly ShareOriginResolver _origins;
    private readonly RecoveryCoordinator _recovery;
    private readonly CoverageTracker _coverage;
    private readonly ScrubJournalProducer _journal;
    private readonly BaselineUpdater _baselineUpdater;
    private readonly LiveSubscriptionMonitor _live;
    private readonly CollectionPipeline _pipeline;
    private readonly RecordingBackfillSource _backfill;
    private readonly ReconciliationScanner _reconciler;
    private readonly LogScrubber _scrubber;
    private readonly Lock _lock = new();
    private readonly Dictionary<int, (long? Before, long? After)> _reconciled = [];
    private IReadOnlyCollection<int> _covered = [];
    private LiveBoundary? _liveBoundary;
    private bool _boundaryClosed;

    public CaptureSession(CaptureServices services, CaptureSessionContext context)
    {
        _services = services;
        _context = context;
        var clock = services.Clock;
        var platform = services.Platform;
        var shares = context.Shares;

        _normalizer = new PathNormalizer(shares.ShareMap, platform.LongPathResolver);
        _origins = new ShareOriginResolver(_normalizer, shares.OriginRoots(context.MachineName, context.MonitoredServerId));
        var decoder = new ActionDecoder();
        IEventCoalescer coalescer = new EventCoalescer(_normalizer, platform.PathExistence, services.Coalescer, clock,
            _origins.SameShare, platform.FileIdentityProvider);
        // #57: Ungepaartes Lesen auf Ordnern (Auflisten) immer, auf Dateien ohne Lese-Überwachung der Freigabe verwerfen.
        // Im Zweifel (Freigabe nicht auflösbar) gilt die Freigabe als lese-überwacht: das Lesen bleibt erhalten
        var notReadAudited = shares.Monitored.Where(s => !s.EnableReadAuditing).Select(s => s.ShareId).ToHashSet();
        var reads = new UnpairedReadPolicy(
            key => !_origins.TryResolve(key, out var origin) || !notReadAudited.Contains(origin.MonitoredShareId),
            platform.PathExistence.IsDirectory);
        ICorrelator correlator = new Correlator(_normalizer, decoder, context.Correlator, clock, reads);
        if (services.Metrics is { } metrics)
        {
            // #54: Coalescing-Quote, Trefferquote, „% NoSubject“ und verworfene Ordner-Zeitstempel (Spec Component 8.2)
            coalescer = new MeteredCoalescer(coalescer, metrics);
            correlator = new MeteredCorrelator(correlator, metrics);
        }
        var rescanner = new SubtreeRescanner(_normalizer, platform.DirectoryScanner, clock);
        _recovery = new RecoveryCoordinator(rescanner, new RecordIdGapDetector(), clock, probe: platform.CreateRecordRangeProbe());
        _coverage = new CoverageTracker(clock, services.CoverageLag);
        _journal = new ScrubJournalProducer(services.JournalWriter, platform.FileSystemRecordCounter);
        // #63: Live Erfasstes ins Baseline-Manifest fortschreiben
        _baselineUpdater = new BaselineUpdater(services.Baselines, _normalizer, platform.DirectoryScanner,
            id => shares.Monitored.FirstOrDefault(s => s.ShareId == id)?.LocalPath);
        var spooled = new SpoolObserverFanOut(_journal, _baselineUpdater);

        var keys = shares.Monitored.Select(s => FsKey(s.ShareId)).Append(SecurityKey).ToList();
        _live = new LiveSubscriptionMonitor(keys);
        var observer = new SecurityEventObserverFanOut(_recovery, _coverage, _journal);
        var fsSources = shares.Monitored
            .Select(s => platform.CreateFileSystemSource(s.LocalPath!, _recovery, this, FsKey(s.ShareId)))
            .ToList();
        var security = platform.CreateSecuritySource(observer, this, SecurityKey);

        _pipeline = new CollectionPipeline(fsSources, [security], coalescer, correlator, services.Pseudonymizer, _origins,
            services.Spool, services.Drainer, services.Pipeline, clock, recovery: _recovery,
            // #58: smbaudit.events.captured je gespooltem Ereignis
            spoolObserver: services.Metrics is { } captured ? new MeteredSpoolObserver(spooled, captured) : spooled);
        // Füllstände der jeweils laufenden Sitzung; eine neue Sitzung (Konfigurationswechsel) übernimmt die Quelle
        services.Metrics?.ObserveDepths(() => _pipeline.GetStatus().ChannelDepth, () => services.Spool.Depth);

        _backfill = new RecordingBackfillSource(platform.CreateBackfillSource(), IsInScope);
        _reconciler = new ReconciliationScanner(_normalizer, decoder, platform.DirectoryScanner, services.Hasher,
            services.Baselines, services.Coverage, _backfill, _pipeline, services.RunRecorder, clock,
            services.Reconciliation, context.Correlator, liveBoundary: this);
        _scrubber = new LogScrubber(services.Journal, services.LedgerConfirmer, platform.EventLogMaintenance,
            services.ScrubRecorder, services.ScrubAlerts, services.Spool, services.Scrub, clock);
    }

    /// <inheritdoc />
    public void OnStarted(CaptureSourceKind kind, string key, bool resumed)
    {
        if (kind == CaptureSourceKind.Security)
            _journal.OnSubscribed(resumed);
        _live.OnStarted(kind, key, resumed);
    }

    /// <inheritdoc />
    public LiveBoundary? Current
    {
        get
        {
            lock (_lock)
                return _liveBoundary;
        }
    }

    /// <inheritdoc />
    public void OnLiveBoundary(long recordId)
    {
        // Nur bis zum ersten Abgleich: danach ist der Beginn verbraucht und darf nicht mehr wandern. Ein Löschen des
        // Protokolls (neue RecordId-Epoche) behandelt der Scanner über den Watermark (Logende unter Watermark: ab 0).
        lock (_lock)
        {
            if (!_boundaryClosed)
                _liveBoundary = new LiveBoundary(recordId, _services.Clock.GetUtcNow().UtcDateTime);
        }
    }

    public Task<PipelineShutdownReport> RunAsync(CancellationToken stoppingToken) => _pipeline.RunAsync(stoppingToken);

    public Task WhenLiveAsync(CancellationToken ct) => _live.WhenAllActiveAsync(ct);

    public PipelineStatus GetStatus() => _pipeline.GetStatus();

    public void Baseline(MonitoredShareConfig share, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(share);
        _recovery.Baseline(share.LocalPath!, ct);
    }

    public async Task<bool> ReconcileAsync(MonitoredShareConfig share, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(share);
        var before = await _services.Coverage.GetAsync(share.ShareId, ct).ConfigureAwait(false);
        var from = before?.LastMonitoredOn is { } monitored
            ? monitored - TimeSpan.FromMilliseconds(_context.Correlator.CorrelationWindowMs)
            : DateTime.MinValue;
        var outcome = await _reconciler.RunAsync(ToModel(share), DateTime.SpecifyKind(from, DateTimeKind.Utc),
            ReconciliationScanType.GapFill, ct).ConfigureAwait(false);
        if (outcome.Status != ReconciliationRunStatus.Completed)
            return false;
        var after = await _services.Coverage.GetAsync(share.ShareId, ct).ConfigureAwait(false);
        lock (_lock)
            _reconciled[share.ShareId] = (before?.LastSeenRecordId, after?.LastSeenRecordId);
        return true;
    }

    public void ArmCoverage(IReadOnlyCollection<int> coveredShareIds)
    {
        ArgumentNullException.ThrowIfNull(coveredShareIds);
        lock (_lock)
        {
            _covered = coveredShareIds.ToList();
            MarkReplayedLocked();
        }
        // Der Live-Beginn gilt nur für den ersten Abgleich dieser Sitzung
        lock (_lock)
        {
            _boundaryClosed = true;
            _liveBoundary = null;
        }
        _coverage.Arm();
    }

    public void ReportPipelineHealth(bool healthy) => _coverage.ReportPipelineHealth(healthy);

    public Task FlushCoverageAsync(CancellationToken ct)
    {
        IReadOnlyCollection<int> covered;
        lock (_lock)
            covered = _covered;
        return _coverage.FlushAsync(covered, _services.Coverage, ct);
    }

    public async Task FlushJournalAsync(CancellationToken ct)
    {
        // Ein Fehler im Manifest darf das Scrub-Journal nicht blockieren; er wird danach weitergereicht
        System.Runtime.ExceptionServices.ExceptionDispatchInfo? failure = null;
        try
        {
            await _baselineUpdater.FlushAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            failure = System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex);
        }
        await _journal.FlushAsync(ct).ConfigureAwait(false);
        failure?.Throw();
    }

    public Task<ScrubResult> ScrubAsync(ScrubTrigger trigger, CancellationToken ct) => _scrubber.RunAsync(trigger, ct);

    public ValueTask DisposeAsync()
    {
        _reconciler.Dispose();
        _journal.Dispose();
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Nur wenn ALLE überwachten Freigaben vollständig abgeglichen sind und jede einen früheren Watermark hatte, ist der
    /// Bereich (kleinster alter, kleinster neuer Watermark] vollständig nachgespielt und darf journalisiert werden.
    /// </summary>
    private void MarkReplayedLocked()
    {
        var monitored = _context.Shares.Monitored.Select(s => s.ShareId).ToList();
        if (monitored.Count == 0 || monitored.Any(id => !_covered.Contains(id) || !_reconciled.ContainsKey(id)))
            return;
        var ranges = monitored.Select(id => _reconciled[id]).ToList();
        if (ranges.Any(r => r.Before is null || r.After is null))
            return;
        var after = ranges.Min(r => r.Before!.Value);
        var upTo = ranges.Min(r => r.After!.Value);
        _journal.MarkReplayed(after, upTo, _backfill.InScopeRecords(), _backfill.OutOfScopeRecords(), _services.Clock.GetUtcNow().UtcDateTime);
    }

    private bool IsInScope(string objectName)
    {
        try
        {
            return _origins.TryResolve(_normalizer.Canonical(objectName), out _);
        }
        catch (ArgumentException)
        {
            // Nicht auswertbarer Pfad: konservativ als überwacht behandeln (nie als Rauschen)
            return true;
        }
    }

    private MonitoredShare ToModel(MonitoredShareConfig share) => new()
    {
        Id = share.ShareId,
        MonitoredServerId = _context.MonitoredServerId,
        UncPath = share.UncPath,
        LocalPath = share.LocalPath,
        DisplayName = share.DisplayName,
        IsEnabled = share.IsEnabled,
        Unresolved = share.Unresolved,
        IncludeSubdirectories = share.IncludeSubdirectories,
        FileFilter = share.FileFilter,
        ExcludePatterns = share.ExcludePatterns,
        EnableReadAuditing = share.EnableReadAuditing,
    };

    private static string FsKey(int shareId) => $"fs:{shareId}";
}

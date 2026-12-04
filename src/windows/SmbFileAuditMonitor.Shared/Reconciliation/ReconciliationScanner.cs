using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Models;
using SmbFileAuditMonitor.Shared.Pipeline;

namespace SmbFileAuditMonitor.Shared.Reconciliation;

/// <summary>
/// Schließt die Lücke zwischen Ausfall und Neustart (Spec 3b.6): spielt das Security-Log ab dem Watermark nach, vergleicht
/// den Baum mit dem Baseline-Manifest (über <see cref="SubtreeRescanner"/>, also ohne Delete unter nicht lesbaren
/// Verzeichnissen) und ordnet beides über die vorhandene <see cref="Correlator"/>-Logik zu. Ergebnisse tragen
/// <see cref="AttributionState.Reconciled"/>; der EventKey-Mechanismus der Pipeline verhindert, dass sie Live-Zeilen
/// überschreiben. Manifest und Watermark werden erst fortgeschrieben, nachdem alle Ereignisse an die Pipeline übergeben
/// sind (Fail-closed). Fehlermeldungen enthalten nur Typnamen, nie Pfade oder Identitäten.
/// </summary>
public sealed class ReconciliationScanner : IReconciliationScanner, IDisposable
{
    private readonly IPathNormalizer _normalizer;
    private readonly IActionDecoder _decoder;
    private readonly IDirectoryScanner _scanner;
    private readonly IFileHasher _hasher;
    private readonly IBaselineStore _baselines;
    private readonly ICoverageStore _coverage;
    private readonly ISecurityLogBackfillSource _log;
    private readonly IReconciledEventSink _sink;
    private readonly IReconciliationRunRecorder _recorder;
    private readonly TimeProvider _clock;
    private readonly ReconciliationOptions _options;
    private readonly CorrelatorOptions _correlation;
    private readonly ILiveBoundarySource? _liveBoundary;
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>Erzeugt den Scanner.</summary>
    public ReconciliationScanner(
        IPathNormalizer normalizer,
        IActionDecoder decoder,
        IDirectoryScanner scanner,
        IFileHasher hasher,
        IBaselineStore baselines,
        ICoverageStore coverage,
        ISecurityLogBackfillSource log,
        IReconciledEventSink sink,
        IReconciliationRunRecorder recorder,
        TimeProvider clock,
        ReconciliationOptions? options = null,
        CorrelatorOptions? correlation = null,
        ILiveBoundarySource? liveBoundary = null)
    {
        _liveBoundary = liveBoundary;
        _normalizer = normalizer ?? throw new ArgumentNullException(nameof(normalizer));
        _decoder = decoder ?? throw new ArgumentNullException(nameof(decoder));
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _hasher = hasher ?? throw new ArgumentNullException(nameof(hasher));
        _baselines = baselines ?? throw new ArgumentNullException(nameof(baselines));
        _coverage = coverage ?? throw new ArgumentNullException(nameof(coverage));
        _log = log ?? throw new ArgumentNullException(nameof(log));
        _sink = sink ?? throw new ArgumentNullException(nameof(sink));
        _recorder = recorder ?? throw new ArgumentNullException(nameof(recorder));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _options = options ?? new ReconciliationOptions();
        _options.Validate();
        _correlation = correlation ?? new CorrelatorOptions();
    }

    /// <summary>Gibt das Gate frei.</summary>
    public void Dispose() => _gate.Dispose();

    /// <inheritdoc />
    public async Task<int> ReconcileAsync(MonitoredShare share, DateTime fromUtc, CancellationToken ct) =>
        (await RunAsync(share, fromUtc, ReconciliationScanType.GapFill, ct).ConfigureAwait(false)).EventsEmitted;

    /// <inheritdoc />
    public Task<ShareCoverage?> GetCoverageAsync(int shareId, CancellationToken ct) => _coverage.GetAsync(shareId, ct);

    /// <summary>Führt einen Lauf aus und protokolliert ihn; wirft nur bei Abbruch oder unbrauchbarer Freigabe.</summary>
    /// <exception cref="InvalidOperationException">Freigabe deaktiviert, nicht aufgelöst oder ohne lokalen Pfad.</exception>
    public async Task<ReconciliationOutcome> RunAsync(
        MonitoredShare share, DateTime fromUtc, ReconciliationScanType scanType, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(share);
        if (!share.IsEnabled || share.Unresolved || string.IsNullOrWhiteSpace(share.LocalPath))
            throw new InvalidOperationException("Die Freigabe ist deaktiviert oder nicht aufgelöst.");
        ct.ThrowIfCancellationRequested();

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await RunCoreAsync(share, fromUtc, scanType, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<ReconciliationOutcome> RunCoreAsync(
        MonitoredShare share, DateTime fromUtc, ReconciliationScanType scanType, CancellationToken ct)
    {
        var startedOn = Now();
        var root = share.LocalPath!;
        var rootKey = _normalizer.Canonical(root);
        var problems = new List<string>();
        var note = (string?)null;

        ShareCoverage? coverage = null;
        BaselineManifest? manifest = null;
        var stateLoaded = true;
        try
        {
            coverage = await _coverage.GetAsync(share.Id, ct).ConfigureAwait(false);
            manifest = await _baselines.LoadAsync(share.Id, _options.MaxManifestEntries, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            stateLoaded = false;
            problems.Add($"Lokaler Zustand: {SqlErrorDescription.Describe(ex)}");
        }

        // ---- Security-Log nachspielen
        var replayed = new List<FileAccessParsed>();
        // #64: Das Live-Abonnement liefert alles, was nach seinem Beginn ins Log geschrieben wird (auch verzögert mit
        // älterem Zeitstempel). Nachgespielt wird deshalb nur bis zum Logende vor dem Beginn des Abonnements.
        var boundary = _liveBoundary?.Current;
        long? newWatermark = null;
        long lost = 0;
        var securityOk = false;
        if (stateLoaded && _options.EnableDowntimeReconciliation)
        {
            try
            {
                var extent = await _log.GetExtentAsync(ct).ConfigureAwait(false);
                if (extent is null)
                {
                    securityOk = true;
                }
                else if (coverage?.LastSeenRecordId is not { } watermark)
                {
                    // Erster Lauf: kein bekannter Ausfall, der Watermark beginnt am aktuellen Logende
                    newWatermark = boundary is null ? extent.NewestRecordId : Math.Min(extent.NewestRecordId, boundary.RecordId);
                    securityOk = true;
                }
                else
                {
                    var after = extent.NewestRecordId < watermark ? 0 : watermark;
                    lost = after > 0 && extent.OldestRecordId > after + 1 ? extent.OldestRecordId - (after + 1) : 0;
                    var upTo = boundary is null ? extent.NewestRecordId : Math.Min(extent.NewestRecordId, boundary.RecordId);
                    upTo = Math.Max(upTo, after);
                    var truncated = false;
                    if (upTo > after)
                    {
                        await foreach (var item in _log.ReadBackwardsAsync(after, upTo, ct).ConfigureAwait(false))
                        {
                            if (replayed.Count >= _options.MaxReplayEvents)
                            {
                                truncated = true;
                                break;
                            }
                            replayed.Add(item);
                        }
                    }
                    newWatermark = upTo;
                    securityOk = !truncated;
                    if (truncated)
                        problems.Add("Security-Log: Nachspiel-Limit überschritten");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                problems.Add($"Security-Log: {SqlErrorDescription.Describe(ex)}");
            }
        }

        // ---- Baum gegen Manifest
        IReadOnlyList<LogicalFsEvent> diff = [];
        BaselineManifest? newManifest = null;
        // Beständige Ordner (vorher und nachher Ordner, nicht im Diff): Lesen daran ist Auflisten (#57). Nur dann wird es
        // verworfen; ein im Ausfall angelegter, gelöschter oder ersetzter Pfad ist unsicher, das Lesen bleibt erhalten
        IReadOnlySet<string> directories = new HashSet<string>(StringComparer.Ordinal);
        var baselineCreated = false;
        var filesScanned = 0;
        var treeWanted = stateLoaded && (manifest is null ? _options.EnableBaselineScan : _options.EnableDowntimeReconciliation);
        if (treeWanted)
        {
            try
            {
                var scanStart = Now();
                var scan = await Task.Run(() => _scanner.Scan(root, ct), ct).ConfigureAwait(false);
                filesScanned = scan.Entries.Count;
                if (scan.Entries.Count > _options.MaxManifestEntries)
                    throw new InvalidDataException("Manifest-Limit");

                if (manifest is not null)
                {
                    var rescanner = new SubtreeRescanner(_normalizer, _scanner, _clock,
                        new SubtreeRescannerOptions { MaxTrackedPaths = _options.MaxManifestEntries });
                    rescanner.Seed(root,
                        manifest.Entries.Select(e => new ScannedEntry(e.DisplayPath, e.LastWriteUtc, e.Length, e.IsDirectory)),
                        manifest.UncertainDirectories);
                    var overflowOn = coverage?.LastMonitoredOn ?? manifest.CapturedOn;
                    diff = rescanner.Rescan(root, overflowOn, scan, scanStart, out _);
                    if (diff.Count > _options.MaxDiffEvents)
                    {
                        diff = [];
                        throw new InvalidDataException("Diff-Limit");
                    }
                }
                else
                {
                    baselineCreated = true;
                }

                newManifest = BuildManifest(scan, manifest, startedOn, ct);
                var changed = diff.Select(d => d.CanonicalPath).ToHashSet(StringComparer.Ordinal);
                var before = (manifest?.Entries ?? []).Where(e => e.IsDirectory).Select(e => e.CanonicalPath)
                    .ToHashSet(StringComparer.Ordinal);
                directories = newManifest.Entries
                    .Where(e => e.IsDirectory && before.Contains(e.CanonicalPath) && !changed.Contains(e.CanonicalPath))
                    .Select(e => e.CanonicalPath)
                    .ToHashSet(StringComparer.Ordinal);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                diff = [];
                newManifest = null;
                baselineCreated = false;
                problems.Add($"Baum: {SqlErrorDescription.Describe(ex)}");
            }
        }

        // ---- Zuordnen und übergeben
        var emitted = 0;
        var unresolved = 0;
        var emitOk = true;
        try
        {
            var events = Reconstruct(share, rootKey, fromUtc, replayed, diff, boundary, directories, out unresolved, out var deferred);
            foreach (var e in events)
            {
                await _sink.WriteAsync(e, ct).ConfigureAwait(false);
                emitted++;
            }
            foreach (var fs in deferred)
                await _sink.DeferAsync(fs, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            emitOk = false;
            problems.Add($"Übergabe: {SqlErrorDescription.Describe(ex)}");
        }

        // ---- Fortschreiben, erst nach vollständiger Übergabe
        if (emitOk)
        {
            try
            {
                if (newManifest is not null)
                    await _baselines.ReplaceAsync(share.Id, newManifest, ct).ConfigureAwait(false);
                if (securityOk && newWatermark is { } mark)
                {
                    var now = Now();
                    await _coverage.AdvanceMonitoredAsync(share.Id, mark, now, ct).ConfigureAwait(false);
                    await _coverage.RecordReconciledAsync(share.Id, mark, now, startedOn, lost, ct).ConfigureAwait(false);
                    if (lost > 0)
                        note = $"Security-Log überschrieben: {lost} Einträge nicht mehr vorhanden";
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                problems.Add($"Fortschreibung: {SqlErrorDescription.Describe(ex)}");
            }
        }

        var status = problems.Count == 0 ? ReconciliationRunStatus.Completed : ReconciliationRunStatus.Failed;
        var error = problems.Count > 0 ? string.Join("; ", problems) : note;
        var record = new ReconciliationRunRecord(
            share.Id, startedOn, Now(), scanType, filesScanned, emitted, status, error);
        var recorded = true;
        try
        {
            await _recorder.RecordAsync(record, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            recorded = false;
        }

        return new ReconciliationOutcome(status, emitted, filesScanned, replayed.Count, unresolved, lost, baselineCreated, recorded);
    }

    private BaselineManifest BuildManifest(
        DirectoryScanResult scan, BaselineManifest? previous, DateTime capturedOn, CancellationToken ct)
    {
        var old = previous?.Entries.ToDictionary(e => e.CanonicalPath, StringComparer.Ordinal)
                  ?? new Dictionary<string, BaselineEntry>(StringComparer.Ordinal);
        var entries = new Dictionary<string, BaselineEntry>(StringComparer.Ordinal);
        foreach (var e in scan.Entries)
        {
            ct.ThrowIfCancellationRequested();
            var key = _normalizer.Canonical(e.Path);
            string? hash = null;
            if (!e.IsDirectory && !e.IsReparsePoint)
            {
                if (old.TryGetValue(key, out var before) && before.Length == e.Length && before.LastWriteUtc == e.LastWriteUtc)
                    hash = before.Sha256;
                else if (e.Length <= _options.MaxHashFileBytes)
                    hash = _hasher.Hash(e.Path, e.Length, ct);
            }
            entries[key] = new BaselineEntry(key, e.Path, e.IsDirectory, e.IsDirectory ? 0 : e.Length, e.LastWriteUtc, hash);
        }

        // Unter nicht lesbaren Verzeichnissen bleibt der bisherige Stand erhalten (keine Aussage über Existenz)
        var failed = scan.FailedDirectories.Select(_normalizer.Canonical).Distinct(StringComparer.Ordinal).ToList();
        foreach (var (key, entry) in old)
        {
            if (!entries.ContainsKey(key) && failed.Exists(f => key == f || IsUnder(key, f)))
                entries[key] = entry;
        }
        if (entries.Count > _options.MaxManifestEntries)
            throw new InvalidDataException("Manifest-Limit");

        return new BaselineManifest(entries.Values.OrderBy(e => e.CanonicalPath, StringComparer.Ordinal).ToList(), failed, capturedOn);
    }

    private List<CorrelatedEvent> Reconstruct(MonitoredShare share, string rootKey, DateTime fromUtc,
        List<FileAccessParsed> replayed, IReadOnlyList<LogicalFsEvent> diff, LiveBoundary? boundary,
        IReadOnlySet<string> directories, out int unresolved, out List<LogicalFsEvent> deferred)
    {
        // #64: Änderungen ohne Log-Beleg kurz vor dem Live-Beginn gehen an die Live-Korrelation; der Beleg kommt dort
        // verzögert an (Grace). Nur Zeitstempel zwischen Grace-Beginn und Live-Beginn; spätere sieht die Live-Erfassung selbst
        // (und ein manipulierter Zeitstempel erzwingt so keine Übergabe). Löschungen bleiben ausgenommen: ihr Zeitpunkt im Diff ist der Scan, nicht die Änderung.
        deferred = [];
        var deferFrom = boundary is null ? (DateTime?)null : boundary.StartedOn - TimeSpan.FromMilliseconds(_correlation.CorrelationGraceMs);
        // Rückwärts gelesen: für die Handle-Zuordnung (4660) in Log-Reihenfolge bringen
        var tracker = new HandleTracker(HandleTrackerOptions.Default);
        var security = new List<(SecurityAuditEvent Event, FileAction Action, string Key)>();
        var unresolvedCount = 0;
        for (var i = replayed.Count - 1; i >= 0; i--)
        {
            var parsed = replayed[i];
            SecurityAuditEvent e;
            switch (tracker.Track(parsed))
            {
                case HandlePassedThrough p:
                    e = p.Parsed.Event;
                    break;
                case HandleDeleteResolved r:
                    e = r.Parsed.Event;
                    break;
                default:
                    unresolvedCount++;
                    continue;
            }
            if (e.Timestamp < fromUtc || string.IsNullOrEmpty(e.ObjectName))
                continue;
            var key = _normalizer.Canonical(e.ObjectName);
            if (!(key == rootKey || IsUnder(key, rootKey)))
                continue;
            var action = e.EventId == 4670
                ? FileAction.PermissionChange
                : _decoder.Map(e.AccessMask, existedBefore: true, isDeleteEvent: e.EventId == 4660);
            // Ohne Lese-Überwachung ist Lesen hier nie relevant: Im Abgleich belegt es keine Ordner-Anlage (#57)
            if (action == FileAction.Read && !share.EnableReadAuditing)
                continue;
            security.Add((e, action, key));
        }
        unresolved = unresolvedCount;

        // Baumänderungen mit dem passenden Log-Eintrag auf denselben Zeitpunkt bringen, damit der Korrelator sie paart
        var byPath = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        for (var i = 0; i < security.Count; i++)
        {
            if (!byPath.TryGetValue(security[i].Key, out var list))
                byPath[security[i].Key] = list = [];
            list.Add(i);
        }
        var used = new HashSet<int>();
        var items = new List<(DateTime Ts, LogicalFsEvent? Fs, SecurityAuditEvent? Sec)>();
        foreach (var fs in diff)
        {
            var best = -1;
            var bestDistance = TimeSpan.MaxValue;
            if (byPath.TryGetValue(fs.CanonicalPath, out var candidates))
            {
                foreach (var i in candidates)
                {
                    if (used.Contains(i) || !IsCompatible(fs, security[i].Action))
                        continue;
                    var distance = (security[i].Event.Timestamp - fs.Timestamp).Duration();
                    if (distance < bestDistance)
                    {
                        best = i;
                        bestDistance = distance;
                    }
                }
            }
            if (best >= 0)
            {
                used.Add(best);
                items.Add((security[best].Event.Timestamp, fs with { Timestamp = security[best].Event.Timestamp }, null));
            }
            else if (deferFrom is { } from && fs.Action != FileAction.Delete
                     && fs.Timestamp >= from && fs.Timestamp <= boundary!.StartedOn)
            {
                deferred.Add(fs);
            }
            else
            {
                items.Add((fs.Timestamp, fs, null));
            }
        }
        foreach (var (e, _, _) in security)
            items.Add((e.Timestamp, null, e));

        var window = TimeSpan.FromMilliseconds(_correlation.CorrelationWindowMs);
        var reads = new UnpairedReadPolicy(_ => share.EnableReadAuditing,
            name => directories.Contains(_normalizer.Canonical(name)));
        var result = new List<CorrelatedEvent>();
        var batch = new List<(DateTime Ts, LogicalFsEvent? Fs, SecurityAuditEvent? Sec)>();
        foreach (var item in items.OrderBy(i => i.Ts))
        {
            if (batch.Count > 0 && (batch.Count >= _options.CorrelationBatchSize || item.Ts - batch[^1].Ts > window * 2))
            {
                Correlate(batch, result, reads);
                batch.Clear();
            }
            batch.Add(item);
        }
        Correlate(batch, result, reads);

        return result.OrderBy(e => e.Timestamp).ThenBy(e => e.CanonicalPath, StringComparer.Ordinal).ToList();
    }

    private void Correlate(List<(DateTime Ts, LogicalFsEvent? Fs, SecurityAuditEvent? Sec)> batch, List<CorrelatedEvent> result,
        UnpairedReadPolicy reads)
    {
        if (batch.Count == 0)
            return;
        var correlator = new Correlator(_normalizer, _decoder, _correlation, _clock, reads);
        foreach (var (_, fs, sec) in batch)
        {
            if (fs is not null)
                correlator.AddFsEvent(fs);
            if (sec is not null)
                correlator.AddSecurityEvent(sec);
        }
        result.AddRange(correlator.FlushAll().Select(e => e with { AttributionState = AttributionState.Reconciled, Recovered = true }));
    }

    private static bool IsCompatible(LogicalFsEvent fs, FileAction secAction) => fs.Action switch
    {
        FileAction.Delete => secAction == FileAction.Delete,
        FileAction.Create or FileAction.Update => secAction is FileAction.Create or FileAction.Update,
        _ => false,
    };

    private static bool IsUnder(string key, string rootKey) =>
        key.Length > rootKey.Length && key.StartsWith(rootKey, StringComparison.Ordinal) && key[rootKey.Length] is '\\' or '/';

    private DateTime Now() => _clock.GetUtcNow().UtcDateTime;
}

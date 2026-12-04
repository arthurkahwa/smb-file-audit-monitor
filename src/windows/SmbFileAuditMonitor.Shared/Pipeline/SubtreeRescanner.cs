using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>Parameter des Rescans (Spec 3b.7).</summary>
public sealed class SubtreeRescannerOptions
{
    /// <summary>
    /// Ohne vorherige <see cref="SubtreeRescanner.Baseline"/> gelten nur Einträge als neu, die höchstens so lange
    /// vor dem Überlauf geschrieben wurden; ältere sind vermutlich Bestand.
    /// </summary>
    public TimeSpan LookbackWithoutBaseline { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>Obergrenze verfolgter Pfade; darüber hinaus werden neue Pfade nicht mehr aufgenommen.</summary>
    public int MaxTrackedPaths { get; init; } = 2_000_000;
}

/// <summary>
/// Rekonstruiert nach einem FileSystemWatcher-Überlauf verpasste Änderungen (Spec 3b.7): Der Teilbaum wird neu
/// aufgelistet und gegen den bekannten Zustand verglichen. Bekannt ist, was die Baseline sah oder was die Engine
/// seither als logisches Ereignis beobachtete (<see cref="Observe"/>). Neue Pfade ergeben <c>Create</c>, neuere
/// Schreibzeitpunkte <c>Update</c>, fehlende Pfade <c>Delete</c>; alle Ergebnisse sind als
/// <see cref="LogicalFsEvent.Recovered"/> markiert. Thread-sicher.
/// </summary>
/// <remarks>
/// Pfade, die während des Scans beobachtet wurden, bleiben unangetastet (kein falsches Delete für eine Datei,
/// die nach dem Auflisten entstand). Nicht erkennbar sind Änderungen, die den Schreibzeitpunkt nicht erhöhen,
/// und Zwischenzustände (z. B. Anlegen und Löschen innerhalb des Überlaufs).
/// </remarks>
public sealed class SubtreeRescanner
{
    private readonly IPathNormalizer _normalizer;
    private readonly IDirectoryScanner _scanner;
    private readonly TimeProvider _clock;
    private readonly SubtreeRescannerOptions _options;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Known> _known = new(StringComparer.Ordinal);
    private readonly HashSet<string> _baselined = new(StringComparer.Ordinal);
    private readonly HashSet<string> _uncertain = new(StringComparer.Ordinal);

    /// <summary>Erzeugt den Rescanner.</summary>
    public SubtreeRescanner(IPathNormalizer normalizer, IDirectoryScanner scanner, TimeProvider clock,
        SubtreeRescannerOptions? options = null)
    {
        _normalizer = normalizer ?? throw new ArgumentNullException(nameof(normalizer));
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _options = options ?? new SubtreeRescannerOptions();
    }

    /// <summary>Anzahl verfolgter Pfade.</summary>
    public int TrackedCount
    {
        get
        {
            lock (_lock)
                return _known.Count;
        }
    }

    /// <summary>Erfasst den Ausgangszustand der Wurzel ohne Ereignisse (beim Start der Überwachung).</summary>
    public void Baseline(string root, CancellationToken ct)
    {
        var scan = _scanner.Scan(root, ct);
        var key = _normalizer.Canonical(root);
        lock (_lock)
        {
            foreach (var failed in scan.FailedDirectories)
                _uncertain.Add(_normalizer.Canonical(failed));
            foreach (var entry in scan.Entries)
                Track(_normalizer.Canonical(entry.Path), entry.Path, entry.LastWriteUtc);
            _baselined.Add(key);
        }
    }

    /// <summary>
    /// Übernimmt einen persistierten Ausgangszustand (Baseline-Manifest, Spec 3b.6) statt einer Live-Auflistung. Der
    /// bisherige Zustand der Wurzel wird dabei nicht gelöscht; gedacht für eine frische Instanz je Lauf.
    /// </summary>
    /// <param name="root">Wurzel (lokaler Pfad).</param>
    /// <param name="entries">Bekannte Einträge mit ihrem damaligen Schreibzeitpunkt.</param>
    /// <param name="uncertainDirectories">Verzeichnisse, die beim Erfassen nicht lesbar waren; dort gilt ein später
    /// gefundener alter Eintrag nicht als neu.</param>
    /// <exception cref="InvalidOperationException">Mehr Einträge als <see cref="SubtreeRescannerOptions.MaxTrackedPaths"/>:
    /// ein stilles Abschneiden würde falsche Create-Ereignisse erzeugen.</exception>
    public void Seed(string root, IEnumerable<ScannedEntry> entries, IEnumerable<string> uncertainDirectories)
    {
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(uncertainDirectories);
        var key = _normalizer.Canonical(root);
        lock (_lock)
        {
            foreach (var directory in uncertainDirectories)
                _uncertain.Add(_normalizer.Canonical(directory));
            foreach (var entry in entries)
            {
                var entryKey = _normalizer.Canonical(entry.Path);
                if (_known.Count >= _options.MaxTrackedPaths && !_known.ContainsKey(entryKey))
                    throw new InvalidOperationException("Der Ausgangszustand überschreitet die Obergrenze verfolgter Pfade.");
                _known[entryKey] = new Known(entry.Path, entry.LastWriteUtc);
            }
            _baselined.Add(key);
        }
    }

    /// <summary>Hält den Zustand nach einem normal gelieferten logischen Ereignis aktuell.</summary>
    public void Observe(LogicalFsEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        lock (_lock)
        {
            switch (e.Action)
            {
                case FileAction.Delete:
                    _known.Remove(e.CanonicalPath);
                    break;
                case FileAction.Create or FileAction.Update:
                    Track(e.CanonicalPath, e.DisplayPath, e.Timestamp);
                    break;
                case FileAction.Rename or FileAction.Move:
                    if (e.OldPath is not null)
                        _known.Remove(_normalizer.Canonical(e.OldPath));
                    Track(e.CanonicalPath, e.DisplayPath, e.Timestamp);
                    break;
            }
        }
    }

    /// <inheritdoc cref="Rescan(string, DateTime, CancellationToken, out int)"/>
    public IReadOnlyList<LogicalFsEvent> Rescan(string root, DateTime overflowOn, CancellationToken ct) =>
        Rescan(root, overflowOn, ct, out _);

    /// <summary>
    /// Listet den Teilbaum auf und liefert die verpassten Änderungen. Unter Verzeichnissen, die nicht aufgelistet
    /// werden konnten, bleibt der bekannte Zustand unverändert: dort wird nie ein Delete abgeleitet.
    /// </summary>
    /// <param name="skippedDirectories">Anzahl nicht auflistbarer Verzeichnisse.</param>
    /// <param name="root">Betroffene Wurzel (lokaler Pfad).</param>
    /// <param name="overflowOn">Zeitpunkt des Überlaufs; nur ohne Baseline relevant.</param>
    /// <exception cref="IOException">Wurzel fehlt oder ist nicht auflistbar (auch <see cref="UnauthorizedAccessException"/>);
    /// es werden keine Ereignisse abgeleitet und der Zustand bleibt unverändert.</exception>
    public IReadOnlyList<LogicalFsEvent> Rescan(string root, DateTime overflowOn, CancellationToken ct,
        out int skippedDirectories)
    {
        var scanStart = _clock.GetUtcNow().UtcDateTime;
        var scan = _scanner.Scan(root, ct);
        return Rescan(root, overflowOn, scan, scanStart, out skippedDirectories);
    }

    /// <summary>
    /// Wie <see cref="Rescan(string, DateTime, CancellationToken, out int)"/>, jedoch mit einer bereits erstellten
    /// Auflistung (der Aufrufer hat die Wurzel bereits gelesen; eine fehlende Wurzel ist dort schon als Fehler aufgefallen).
    /// </summary>
    /// <param name="scanStartedOn">Beginn der Auflistung; zwischenzeitlich beobachtete Pfade bleiben unangetastet.</param>
    public IReadOnlyList<LogicalFsEvent> Rescan(string root, DateTime overflowOn, DirectoryScanResult scan,
        DateTime scanStartedOn, out int skippedDirectories)
    {
        ArgumentNullException.ThrowIfNull(scan);
        var scanStart = scanStartedOn;
        var rootKey = _normalizer.Canonical(root);
        var listing = scan.Entries;
        var failedKeys = scan.FailedDirectories.Select(_normalizer.Canonical).Distinct(StringComparer.Ordinal).ToList();
        skippedDirectories = failedKeys.Count;

        var now = _clock.GetUtcNow().UtcDateTime;
        var result = new List<LogicalFsEvent>();
        lock (_lock)
        {
            var baselined = _baselined.Contains(rootKey);
            var cutoff = overflowOn - _options.LookbackWithoutBaseline;
            var seen = new HashSet<string>(StringComparer.Ordinal);

            foreach (var entry in listing.OrderBy(e => e.Path, StringComparer.Ordinal))
            {
                var key = _normalizer.Canonical(entry.Path);
                seen.Add(key);
                if (_known.TryGetValue(key, out var known))
                {
                    if (known.ObservedOn >= scanStart)
                        continue;
                    if (entry.LastWriteUtc > known.ObservedOn)
                        result.Add(new LogicalFsEvent(key, entry.Path, FileAction.Update, entry.LastWriteUtc, null, true,
                            IsDirectory: entry.IsDirectory));
                    _known[key] = new Known(entry.Path, entry.LastWriteUtc);
                }
                else if ((baselined && !IsUnderAny(key, _uncertain)) || entry.LastWriteUtc >= cutoff)
                {
                    result.Add(new LogicalFsEvent(key, entry.Path, FileAction.Create, entry.LastWriteUtc, null, true,
                            IsDirectory: entry.IsDirectory));
                    Track(key, entry.Path, entry.LastWriteUtc);
                }
                else
                {
                    Track(key, entry.Path, entry.LastWriteUtc);
                }
            }

            var gone = _known
                .Where(kv => IsUnder(kv.Key, rootKey) && !seen.Contains(kv.Key) && kv.Value.ObservedOn < scanStart
                             && !IsUnderAny(kv.Key, failedKeys))
                .OrderBy(kv => kv.Key, StringComparer.Ordinal)
                .ToList();
            foreach (var (key, value) in gone)
            {
                _known.Remove(key);
                result.Add(new LogicalFsEvent(key, value.DisplayPath, FileAction.Delete, now, null, true));
            }

            _baselined.Add(rootKey);

            // Früher unlesbare Verzeichnisse, die jetzt lesbar waren, gelten ab sofort als etabliert
            _uncertain.RemoveWhere(u => IsUnder(u, rootKey) && !IsUnderAny(u, failedKeys) && !failedKeys.Contains(u));
        }

        return result;
    }

    private void Track(string key, string displayPath, DateTime observedOn)
    {
        if (_known.Count >= _options.MaxTrackedPaths && !_known.ContainsKey(key))
            return;
        _known[key] = new Known(displayPath, observedOn);
    }

    private static bool IsUnderAny(string key, IEnumerable<string> directories) =>
        directories.Any(d => key == d || IsUnder(key, d));

    private static bool IsUnder(string key, string rootKey) =>
        key.Length > rootKey.Length
        && key.StartsWith(rootKey, StringComparison.Ordinal)
        && key[rootKey.Length] is '\\' or '/';

    private sealed record Known(string DisplayPath, DateTime ObservedOn);
}

namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>Parameter der Move-Erkennung (Spec 3b.10).</summary>
public sealed record MoveDetectorOptions
{
    /// <summary>Maximaler Zeitabstand ±ms zwischen Löschung und Anlage.</summary>
    public int WindowMs { get; init; } = 5000;

    /// <summary>Obergrenze wartender Löschungen bzw. Anlagen (je Art); darüber fällt das älteste zuerst heraus.</summary>
    public int MaxPending { get; init; } = 10_000;

    /// <summary>Kapazität des Größen-Caches (zuletzt gesehene Dateigröße je Pfad, nötig für Löschungen).</summary>
    public int SizeCacheCapacity { get; init; } = 50_000;
}

/// <summary>
/// Erkennt Verschiebungen zwischen zwei überwachten Freigaben desselben Servers (Spec 3b.10): Löschung in
/// Freigabe A und Anlage in Freigabe B mit gleichem Dateinamen, gleicher Größe und nahem Zeitstempel.
/// Liefert zusätzlich ein synthetisches <see cref="FileAction.Move"/>; Delete und Create bleiben unverändert.
/// </summary>
/// <remarks>
/// <para>Die Größe einer gelöschten Datei ist nicht mehr lesbar. Deshalb merkt sich der Detektor die Größe jeder
/// beobachteten Anlage/Änderung (über <see cref="IFileMetadataProvider"/>) und schlägt sie bei der Löschung nach.
/// Ohne bekannte Größe auf einer der beiden Seiten wird bewusst nicht gepaart (keine Falschmeldungen).</para>
/// <para>Der Move trägt nur das <see cref="SubjectIdentity"/> des Create-Ereignisses (bzw. der Löschung) und
/// durchläuft danach dieselbe Pseudonymisierung wie jedes andere Ereignis.</para>
/// </remarks>
public sealed class MoveDetector
{
    private readonly IFileMetadataProvider _metadata;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _window;
    private readonly int _maxPending;
    private readonly Lock _lock = new();
    private readonly LruCache<string, long> _sizes;
    private readonly List<Pending> _deletes = [];
    private readonly List<Pending> _creates = [];

    /// <summary>Erzeugt den Detektor.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Ungültige Optionen.</exception>
    public MoveDetector(IFileMetadataProvider metadata, MoveDetectorOptions options, TimeProvider clock)
    {
        _metadata = metadata ?? throw new ArgumentNullException(nameof(metadata));
        ArgumentNullException.ThrowIfNull(options);
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.WindowMs);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxPending);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.SizeCacheCapacity);
        _window = TimeSpan.FromMilliseconds(options.WindowMs);
        _maxPending = options.MaxPending;
        _sizes = new LruCache<string, long>(options.SizeCacheCapacity, StringComparer.Ordinal);
    }

    /// <summary>Anzahl wartender, noch ungepaarter Löschungen und Anlagen.</summary>
    public int PendingCount
    {
        get
        {
            lock (_lock)
                return _deletes.Count + _creates.Count;
        }
    }

    /// <summary>
    /// Nimmt ein korreliertes Ereignis der Freigabe <paramref name="shareId"/> auf und liefert die dadurch
    /// vervollständigten Moves (leer oder genau einer).
    /// </summary>
    public IReadOnlyList<CorrelatedEvent> Observe(int shareId, CorrelatedEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        lock (_lock)
        {
            switch (e.Action)
            {
                case FileAction.Update:
                    Remember(e.CanonicalPath);
                    return [];
                case FileAction.Create:
                    return ObserveCreate(shareId, e);
                case FileAction.Delete:
                    return ObserveDelete(shareId, e);
                default:
                    return [];
            }
        }
    }

    /// <summary>Verwirft wartende Ereignisse, die älter als das Fenster sind (Aufruf im Pipeline-Takt).</summary>
    public void Purge()
    {
        var cutoff = _clock.GetUtcNow() - _window;
        lock (_lock)
        {
            _deletes.RemoveAll(p => p.ArrivedOn < cutoff);
            _creates.RemoveAll(p => p.ArrivedOn < cutoff);
        }
    }

    private IReadOnlyList<CorrelatedEvent> ObserveCreate(int shareId, CorrelatedEvent e)
    {
        if (!_metadata.TryGetSize(e.CanonicalPath, out var size))
            return [];
        _sizes.Set(e.CanonicalPath, size);
        var create = new Pending(shareId, e, size, _clock.GetUtcNow());

        var delete = TakeClosest(_deletes, create);
        if (delete is not null)
            return [BuildMove(delete.Event, create.Event)];

        Add(_creates, create);
        return [];
    }

    private IReadOnlyList<CorrelatedEvent> ObserveDelete(int shareId, CorrelatedEvent e)
    {
        if (!_sizes.TryGet(e.CanonicalPath, out var size))
            return [];
        var delete = new Pending(shareId, e, size, _clock.GetUtcNow());

        var create = TakeClosest(_creates, delete);
        if (create is not null)
            return [BuildMove(delete.Event, create.Event)];

        Add(_deletes, delete);
        return [];
    }

    private void Remember(string canonicalPath)
    {
        if (_metadata.TryGetSize(canonicalPath, out var size))
            _sizes.Set(canonicalPath, size);
    }

    private void Add(List<Pending> list, Pending pending)
    {
        list.Add(pending);
        if (list.Count > _maxPending)
            list.RemoveAt(0);
    }

    /// <summary>Entnimmt aus <paramref name="candidates"/> den zeitlich nächsten Partner anderer Freigabe.</summary>
    private Pending? TakeClosest(List<Pending> candidates, Pending other)
    {
        var name = FileName(other.Event.CanonicalPath);
        Pending? best = null;
        var bestDistance = TimeSpan.MaxValue;
        foreach (var c in candidates)
        {
            if (c.ShareId == other.ShareId || c.Size != other.Size
                || !string.Equals(FileName(c.Event.CanonicalPath), name, StringComparison.Ordinal))
                continue;
            var distance = (c.Event.Timestamp - other.Event.Timestamp).Duration();
            if (distance > _window || distance >= bestDistance)
                continue;
            best = c;
            bestDistance = distance;
        }
        if (best is not null)
            candidates.Remove(best);
        return best;
    }

    private static CorrelatedEvent BuildMove(CorrelatedEvent delete, CorrelatedEvent create)
    {
        var useDelete = create.Subject is null;
        var source = useDelete ? delete : create;
        return new CorrelatedEvent(
            create.CanonicalPath,
            create.DisplayPath,
            FileAction.Move,
            create.Timestamp,
            delete.DisplayPath,
            source.Subject,
            source.AttributionState,
            Math.Min(create.CorrelationConfidence, delete.CorrelationConfidence),
            source.AmbiguousCandidates);
    }

    // Kanonische Pfade sind kleingeschrieben; der Name wird an '\' abgetrennt
    private static string FileName(string canonicalPath)
    {
        var i = canonicalPath.LastIndexOf('\\');
        return i < 0 ? canonicalPath : canonicalPath[(i + 1)..];
    }

    private sealed record Pending(int ShareId, CorrelatedEvent Event, long Size, DateTimeOffset ArrivedOn);
}

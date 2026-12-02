using SmbFileAuditMonitor.Shared.EventLog;

namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>Parameter der Client-Adress-Anreicherung (Spec 3b.4 Punkt 7).</summary>
public sealed record ClientAddressEnricherOptions
{
    /// <summary>Maximaler Zeitabstand ±ms zwischen 5145- und korreliertem Ereignis (wie das Korrelationsfenster).</summary>
    public int WindowMs { get; init; } = 2000;

    /// <summary>Lebensdauer eines gepufferten 5145-Ereignisses (ab Eingang).</summary>
    public int TtlMs { get; init; } = 30_000;

    /// <summary>Obergrenze des Puffers; darüber fällt das älteste Ereignis zuerst heraus.</summary>
    public int MaxBuffered { get; init; } = 50_000;
}

/// <summary>
/// Reine Anreicherung: ordnet 5145-Client-Adressen korrelierten Ereignissen zu (Pfad + Zeitstempel + Subjekt-SID).
/// Erzeugt nie ein Ereignis, ändert nie die Zuordnung und blockiert nie; ohne Treffer bleibt die Adresse <c>null</c>.
/// Die Adresse ist ein personenbezogenes Datum und wird hier weder protokolliert noch in Ausnahmetexte übernommen.
/// </summary>
public sealed class ClientAddressEnricher
{
    private const string NtObjectPrefix = @"\??\";

    private readonly IPathNormalizer _normalizer;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _window;
    private readonly TimeSpan _ttl;
    private readonly int _maxBuffered;
    private readonly Lock _lock = new();
    private readonly LinkedList<Entry> _entries = new();

    /// <summary>Erzeugt den Anreicherer.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Ungültige Optionen.</exception>
    public ClientAddressEnricher(IPathNormalizer normalizer, ClientAddressEnricherOptions options, TimeProvider clock)
    {
        _normalizer = normalizer ?? throw new ArgumentNullException(nameof(normalizer));
        ArgumentNullException.ThrowIfNull(options);
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.WindowMs);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.TtlMs);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxBuffered);
        _window = TimeSpan.FromMilliseconds(options.WindowMs);
        _ttl = TimeSpan.FromMilliseconds(options.TtlMs);
        _maxBuffered = options.MaxBuffered;
    }

    /// <summary>Anzahl gepufferter 5145-Ereignisse.</summary>
    public int Count
    {
        get
        {
            lock (_lock)
                return _entries.Count;
        }
    }

    /// <summary>
    /// Puffert ein 5145-Ereignis. Liefert <c>false</c>, wenn es nicht verwertbar ist (ungültige Adresse,
    /// kein lokaler Freigabepfad); das ist kein Fehler.
    /// </summary>
    public bool Add(ShareAccessParsed e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (!ClientAddressNormalizer.TryNormalize(e.ClientAddress, out var address))
            return false;
        if (!TryBuildCanonicalPath(e, out var path))
            return false;

        var entry = new Entry(path, e.Subject.Sid, e.Timestamp, address, _clock.GetUtcNow());
        lock (_lock)
        {
            _entries.AddLast(entry);
            while (_entries.Count > _maxBuffered)
                _entries.RemoveFirst();
        }
        return true;
    }

    /// <summary>
    /// Sucht die Client-Adresse zu einem korrelierten Ereignis; bei mehreren Treffern gewinnt der zeitlich
    /// nächste. Der Treffer bleibt im Puffer, weil ein Zugriff mehrere Ereignisse erzeugen kann.
    /// </summary>
    public string? Find(CorrelatedEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (e.Subject is null)
            return null;

        Entry? best = null;
        var bestDistance = TimeSpan.MaxValue;
        lock (_lock)
        {
            foreach (var entry in _entries)
            {
                if (!string.Equals(entry.CanonicalPath, e.CanonicalPath, StringComparison.Ordinal)
                    || !string.Equals(entry.Sid, e.Subject.Sid, StringComparison.OrdinalIgnoreCase))
                    continue;
                var distance = (entry.Timestamp - e.Timestamp).Duration();
                if (distance > _window || distance >= bestDistance)
                    continue;
                best = entry;
                bestDistance = distance;
            }
        }
        return best?.Address;
    }

    /// <summary>Entfernt abgelaufene Einträge (Aufruf im Pipeline-Takt).</summary>
    public void Purge()
    {
        var cutoff = _clock.GetUtcNow() - _ttl;
        lock (_lock)
        {
            var node = _entries.First;
            while (node is not null)
            {
                var next = node.Next;
                if (node.Value.ArrivedOn < cutoff)
                    _entries.Remove(node);
                node = next;
            }
        }
    }

    private bool TryBuildCanonicalPath(ShareAccessParsed e, out string canonical)
    {
        canonical = string.Empty;
        if (string.IsNullOrWhiteSpace(e.ShareLocalPath))
            return false;

        var root = e.ShareLocalPath.StartsWith(NtObjectPrefix, StringComparison.Ordinal)
            ? e.ShareLocalPath[NtObjectPrefix.Length..]
            : e.ShareLocalPath;
        var relative = (e.RelativeTargetName ?? string.Empty).Trim('\\', '/');
        var full = relative.Length == 0 ? root : root.TrimEnd('\\') + '\\' + relative;
        try
        {
            canonical = _normalizer.Canonical(full);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private sealed record Entry(string CanonicalPath, string Sid, DateTime Timestamp, string Address, DateTimeOffset ArrivedOn);
}

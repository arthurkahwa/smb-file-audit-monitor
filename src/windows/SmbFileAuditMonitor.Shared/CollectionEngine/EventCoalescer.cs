using System.Text.RegularExpressions;

namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>Parameter für Coalescing und Temp-Rename-Erkennung (Spec 3b.3, 3b.12).</summary>
public sealed class CoalescerOptions
{
    /// <summary>Fensterbreite je kanonischem Pfad.</summary>
    public int CoalesceWindowMs { get; init; } = 750;

    /// <summary>Kapazität von <c>RecentPaths</c>.</summary>
    public int RecentPathCacheSize { get; init; } = 50_000;

    /// <summary>Dateinamenmuster temporärer Speicherdateien; GUID-Namen werden immer erkannt.</summary>
    public IReadOnlyList<string> TempPatterns { get; init; } = ["~$*", "*.tmp", "*.partial"];

    /// <summary>Nach dem Coalescing verworfene Dateinamen (Eigenrauschen).</summary>
    public IReadOnlyList<string> ExcludePatterns { get; init; } = ["~$*", "*.tmp"];
}

/// <summary>
/// Fasst FSW-Rohereignisse je Pfad zu logischen Ereignissen zusammen.
/// </summary>
public interface IEventCoalescer
{
    /// <summary>Nimmt ein Rohereignis auf und liefert alle dadurch (nach Ereigniszeit) geschlossenen Fenster.</summary>
    IEnumerable<LogicalFsEvent> Push(RawFsEvent e);

    /// <summary>Schließt alle Fenster, deren Laufzeit nach aktueller Uhrzeit abgelaufen ist.</summary>
    IEnumerable<LogicalFsEvent> Flush();

    /// <summary>
    /// Schließt beim geordneten Herunterfahren sofort alle offenen Fenster, unabhängig von ihrer Laufzeit.
    /// Jedes Fenster wird genau einmal emittiert; danach ist der Coalescer leer.
    /// </summary>
    IEnumerable<LogicalFsEvent> FlushAll();

    /// <summary>Anzahl offener Fenster (nur im Speicher gehaltene Ereignisse).</summary>
    int PendingCount { get; }
}

/// <summary>
/// Coalescing nach höchster Absicht (Delete &gt; Create &gt; Rename/Move &gt; Update &gt; Read) mit Zeitstempel des
/// ersten Ereignisses, Erkennung des Temp-Rename-Speichermusters, Verschieben innerhalb der Freigabe als
/// <see cref="FileAction.Move"/> und Ausschluss erst nach dem Coalescing.
/// </summary>
public sealed partial class EventCoalescer : IEventCoalescer
{
    private readonly IPathNormalizer _normalizer;
    private readonly IPathExistence _existence;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _window;
    private readonly Regex[] _tempPatterns;
    private readonly Regex[] _excludePatterns;
    private readonly LruCache<string, bool> _recentPaths;
    private readonly Func<string, string, bool> _sameShare;
    private readonly IFileIdentityProvider? _identities;
    // null = Grabstein: am Pfad liegt kein Objekt mit bekannter, eindeutiger ID (LruCache kennt kein Entfernen)
    private readonly LruCache<string, FileIdentity?> _knownIdentities;
    private readonly Dictionary<string, Window> _open = new(StringComparer.Ordinal);
    private readonly Lock _lock = new();

    /// <summary>Erzeugt den Coalescer.</summary>
    /// <param name="sameShare">Gehören zwei kanonische Pfade zur selben überwachten Freigabe? Nur dann wird
    /// Deleted+Created zu einem Move zusammengeführt; zwischen Freigaben bleiben Delete und Create erhalten
    /// (Spec 3b.10). Ohne Angabe gelten alle Pfade als eine Freigabe.</param>
    /// <param name="identities">Datei-IDs als Beweis einer Verschiebung (#49). Ohne Quelle wird nie zu einem Move
    /// zusammengeführt; Delete und Create bleiben dann getrennt.</param>
    public EventCoalescer(IPathNormalizer normalizer, IPathExistence existence, CoalescerOptions options, TimeProvider clock,
        Func<string, string, bool>? sameShare = null, IFileIdentityProvider? identities = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _normalizer = normalizer;
        _existence = existence;
        _clock = clock;
        _window = TimeSpan.FromMilliseconds(options.CoalesceWindowMs);
        _tempPatterns = options.TempPatterns.Select(GlobToRegex).ToArray();
        _excludePatterns = options.ExcludePatterns.Select(GlobToRegex).ToArray();
        _recentPaths = new LruCache<string, bool>(options.RecentPathCacheSize, StringComparer.Ordinal);
        _sameShare = sameShare ?? ((_, _) => true);
        _identities = identities;
        _knownIdentities = new LruCache<string, FileIdentity?>(options.RecentPathCacheSize, StringComparer.Ordinal);
    }

    /// <inheritdoc />
    public IEnumerable<LogicalFsEvent> Push(RawFsEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        lock (_lock)
        {
            var closed = Close(w => e.Timestamp - w.Start >= _window);
            Apply(e, closed);
            closed.Sort((a, b) => a.Timestamp.CompareTo(b.Timestamp));
            return closed;
        }
    }

    /// <inheritdoc />
    public IEnumerable<LogicalFsEvent> Flush()
    {
        var now = _clock.GetUtcNow().UtcDateTime;
        lock (_lock)
            return Close(w => now - w.Start >= _window);
    }

    /// <inheritdoc />
    public IEnumerable<LogicalFsEvent> FlushAll()
    {
        lock (_lock)
            return Close(_ => true);
    }

    /// <inheritdoc />
    public int PendingCount
    {
        get
        {
            lock (_lock)
                return _open.Count;
        }
    }

    /// <param name="closedEarly">Nimmt Fenster auf, die durch <paramref name="e"/> vorzeitig geschlossen werden.</param>
    private void Apply(RawFsEvent e, List<LogicalFsEvent> closedEarly)
    {
        var key = _normalizer.Canonical(e.Path);
        switch (e.Kind)
        {
            // Speichermuster nur, wenn die Temp-Datei im offenen Fenster beobachtet wurde
            case FsChangeKind.Renamed when e.OldPath is not null && IsTemp(e.OldPath) && !IsTemp(e.Path)
                                           && _open.ContainsKey(_normalizer.Canonical(e.OldPath)):
                ApplyTempSave(e, key);
                break;
            case FsChangeKind.Renamed when e.OldPath is not null:
                _recentPaths.Set(_normalizer.Canonical(e.OldPath), false);
                ForgetIdentity(_normalizer.Canonical(e.OldPath));
                Merge(key, e, FileAction.Rename, e.OldPath, closedEarly);
                _recentPaths.Set(key, true);
                RememberIdentity(key, e.Path);
                break;
            case FsChangeKind.Created when TryTakeMoveSource(key, e.Path, out var source):
                _open[key] = new Window(e.Path, source.Start, FileAction.Move, source.DisplayPath);
                _recentPaths.Set(key, true);
                break;
            case FsChangeKind.Created or FsChangeKind.Renamed:
                Merge(key, e, FileAction.Create, null, closedEarly);
                _recentPaths.Set(key, true);
                RememberIdentity(key, e.Path);
                MarkDirectory(key, e.Path);
                break;
            case FsChangeKind.Changed:
                Merge(key, e, FileAction.Update, null, closedEarly);
                MarkDirectory(key, e.Path);
                _recentPaths.Set(key, true);
                RememberIdentity(key, e.Path);
                break;
            case FsChangeKind.Deleted:
                Merge(key, e, FileAction.Delete, null, closedEarly);
                _recentPaths.Set(key, false);
                // Die zuletzt am Pfad gesehene Datei-ID wandert ins Lösch-Fenster (Beweisgrundlage für einen Move) und
                // ist damit verbraucht: eine spätere Löschung am selben Pfad erbt sie nie
                if (_knownIdentities.TryGet(key, out var identity) && identity is not null)
                    _open[key] = _open[key] with { Identity = identity };
                ForgetIdentity(key);
                break;
        }
    }

    /// <summary>
    /// <c>Create tmp → Write tmp → Delete original → Rename tmp → original</c> wird zu einem einzigen
    /// Update (bzw. Create, falls das Original nie existierte) auf dem Zielpfad.
    /// </summary>
    private void ApplyTempSave(RawFsEvent e, string key)
    {
        var tempKey = _normalizer.Canonical(e.OldPath!);
        _open.Remove(tempKey, out var temp);
        ForgetIdentity(tempKey);
        var start = Min(e.Timestamp, temp!.Start);
        _recentPaths.Set(tempKey, false);

        bool existedBefore;
        if (_open.Remove(key, out var target))
        {
            start = Min(start, target.Start);
            existedBefore = target.Action != FileAction.Create || TargetExistedBefore(key, e.Path);
        }
        else
        {
            existedBefore = TargetExistedBefore(key, e.Path);
        }

        _open[key] = new Window(e.Path, start, existedBefore ? FileAction.Update : FileAction.Create, null);
        _recentPaths.Set(key, true);
        RememberIdentity(key, e.Path);
    }

    /// <summary>
    /// Verschieben innerhalb der überwachten Freigabe (#49): Der FileSystemWatcher meldet es als <c>Deleted</c> am
    /// alten und unmittelbar folgendes <c>Created</c> am neuen Pfad. Zusammengeführt wird nur mit Beweis, dass
    /// dasselbe Objekt verschoben und nicht gelöscht wurde: Die Datei-ID am neuen Pfad gleicht der zuletzt am alten
    /// Pfad gesehenen (Name und Größe genügen nicht, beides lässt sich nachbilden). Zusätzlich: genau ein solches
    /// offenes Lösch-Fenster derselben Freigabe, das Ziel hat noch kein offenes Fenster, und die Anlage liegt im
    /// Coalescing-Fenster der Löschung (beim Push sind ältere Fenster bereits geschlossen). Ohne Beweis bleiben
    /// Delete und Create getrennt – eine Löschung geht nie in einem Move verloren.
    /// </summary>
    private bool TryTakeMoveSource(string key, string path, out Window source)
    {
        source = null!;
        if (_identities is null || _open.ContainsKey(key) || !TryReadIdentity(key, path, out var identity))
            return false;

        var candidates = _open
            .Where(kv => kv.Value.Action == FileAction.Delete
                         && kv.Value.Identity == identity
                         && _sameShare(kv.Key, key))
            .Take(2)
            .ToList();
        if (candidates.Count != 1)
            return false;

        _open.Remove(candidates[0].Key);
        source = candidates[0].Value;
        return true;
    }

    /// <summary>
    /// Kennzeichnet Ordner (#50): Der Korrelator verwirft deren Änderungszeit-Meldungen ohne Nachweis und ordnet
    /// Zugriffe zum Anlegen darin den Kindern statt dem Ordner selbst zu.
    /// </summary>
    private void MarkDirectory(string key, string path)
    {
        if (_existence.IsDirectory(path))
            _open[key] = _open[key] with { IsDirectory = true };
    }

    /// <summary>Merkt sich die aktuelle Datei-ID des Pfads (nur mit Identitätsquelle).</summary>
    private void RememberIdentity(string key, string path)
    {
        if (_identities is not null)
            TryReadIdentity(key, path, out _);
    }

    /// <summary>
    /// Liest die Datei-ID am Pfad und hält den Cache aktuell. Im Zweifel nie paaren (fail closed): Ist die ID nicht
    /// lesbar oder nicht eindeutig (mehrere Hardlinks teilen sie), wird ein früherer Eintrag verworfen.
    /// </summary>
    private bool TryReadIdentity(string key, string path, out FileIdentity identity)
    {
        if (_identities!.TryGetIdentity(path, out identity) && identity.IsUnique)
        {
            _knownIdentities.Set(key, identity);
            return true;
        }
        ForgetIdentity(key);
        return false;
    }

    private void ForgetIdentity(string key)
    {
        if (_identities is not null)
            _knownIdentities.Set(key, null);
    }

    private bool TargetExistedBefore(string key, string path) =>
        _recentPaths.TryGet(key, out var known) ? known : _existence.Exists(path);

    private void Merge(string key, RawFsEvent e, FileAction action, string? oldPath, List<LogicalFsEvent> closedEarly)
    {
        if (!_open.TryGetValue(key, out var window))
        {
            _open[key] = new Window(e.Path, e.Timestamp, action, oldPath);
            return;
        }
        if (Rank(action) <= Rank(window.Action))
            return;

        // Umbenennen/Verschieben geht nie in einer höherrangigen Folgeaktion auf, sonst verschwände der alte Pfad:
        // Fenster vorzeitig schließen und für die Folgeaktion ein neues öffnen
        if (window.Action is FileAction.Rename or FileAction.Move)
        {
            if (!IsExcluded(window))
                closedEarly.Add(ToLogical(key, window));
            _open[key] = new Window(e.Path, e.Timestamp, action, oldPath);
            return;
        }
        _open[key] = window with { Action = action, OldPath = action == FileAction.Rename ? oldPath : null };
    }

    private List<LogicalFsEvent> Close(Func<Window, bool> due)
    {
        var result = new List<LogicalFsEvent>();
        foreach (var (key, w) in _open.Where(kv => due(kv.Value)).ToList())
        {
            _open.Remove(key);
            if (!IsExcluded(w))
                result.Add(ToLogical(key, w));
        }
        result.Sort((a, b) => a.Timestamp.CompareTo(b.Timestamp));
        return result;
    }

    /// <summary>
    /// Ausgeschlossen nur, wenn Ziel- und ggf. Quellname ausgeschlossen sind – ein Umbenennen
    /// „geheim.xlsx → x.tmp“ darf nicht als Eigenrauschen verschwinden.
    /// </summary>
    private bool IsExcluded(Window w) =>
        Matches(_excludePatterns, w.DisplayPath) && (w.OldPath is null || Matches(_excludePatterns, w.OldPath));

    private bool IsTemp(string path) =>
        Matches(_tempPatterns, path) || GuidName().IsMatch(FileName(path));

    private static bool Matches(Regex[] patterns, string path)
    {
        var name = FileName(path);
        return patterns.Any(p => p.IsMatch(name));
    }

    private static string FileName(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    private static int Rank(FileAction action) => action switch
    {
        FileAction.Delete => 5,
        FileAction.Create => 4,
        FileAction.Rename or FileAction.Move => 3,
        FileAction.Update => 2,
        FileAction.Read => 1,
        _ => 0,
    };

    private static DateTime Min(DateTime a, DateTime b) => a <= b ? a : b;

    private static Regex GlobToRegex(string glob) => new(
        "^" + Regex.Escape(glob).Replace(@"\*", ".*", StringComparison.Ordinal).Replace(@"\?", ".", StringComparison.Ordinal) + "$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    [GeneratedRegex(@"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?(\.[^.]+)?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GuidName();

    private static LogicalFsEvent ToLogical(string key, Window w) =>
        new(key, w.DisplayPath, w.Action, w.Start, w.OldPath, IsDirectory: w.IsDirectory);

    /// <param name="Identity">Datei-ID vor der Löschung (nur bei Delete-Fenstern, wenn bekannt).</param>
    /// <param name="IsDirectory">Für eine Änderung im Fenster als Ordner erkannt.</param>
    private sealed record Window(string DisplayPath, DateTime Start, FileAction Action, string? OldPath,
        FileIdentity? Identity = null, bool IsDirectory = false);
}

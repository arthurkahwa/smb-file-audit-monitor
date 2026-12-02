using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.EventLog;

/// <summary>Grenzen des <see cref="HandleTracker"/>.</summary>
/// <param name="EntryLifetime">Wie lange ein geöffnetes Handle nach dem letzten 4656/4663/4670 zuordenbar bleibt,
/// gemessen an den Ereigniszeiten (nicht an der Uhrzeit des Lesens – Rückstau verfälscht sonst die Zuordnung).</param>
/// <param name="Capacity">Maximale Anzahl gemerkter Handles (LRU-Verdrängung).</param>
public sealed record HandleTrackerOptions(TimeSpan EntryLifetime, int Capacity)
{
    /// <summary>Standardwerte: 10 Minuten, 50 000 Handles.</summary>
    public static HandleTrackerOptions Default { get; } = new(TimeSpan.FromMinutes(10), 50_000);
}

/// <summary>Ergebnis von <see cref="HandleTracker.Track"/>. Genau einer von drei Fällen.</summary>
public abstract record HandleTrackResult;

/// <summary>4656/4663/4670: unverändert durchgereicht (Handle wurde gemerkt).</summary>
public sealed record HandlePassedThrough(FileAccessParsed Parsed) : HandleTrackResult;

/// <summary>4660 mit ergänztem <c>ObjectName</c> (und <c>ObjectType</c>) aus dem zugehörigen 4656/4663.</summary>
public sealed record HandleDeleteResolved(FileAccessParsed Parsed) : HandleTrackResult;

/// <summary>
/// 4660 ohne zuordenbares Handle. Wird nie still verworfen, sondern als eigener Fallback gemeldet
/// und in <see cref="HandleTracker.UnresolvedCount"/> gezählt. <c>ObjectName</c> bleibt leer.
/// </summary>
/// <param name="Reason">Deutsche Begründung ohne Klaridentität (DSGVO).</param>
public sealed record HandleDeleteUnresolved(FileAccessParsed Parsed, string Reason) : HandleTrackResult;

/// <summary>
/// Verknüpft Löschungen (4660, ohne Pfad) über HandleId + ProcessId + Prozessname + Subjekt-SID mit dem
/// vorausgehenden 4656/4663/4670 desselben Handles. Erwartet die Ereignisse in Log-Reihenfolge
/// (RecordId aufsteigend). Speicher ist durch die LRU-Kapazität begrenzt; zusätzlich verfallen Einträge
/// nach <see cref="HandleTrackerOptions.EntryLifetime"/> (Ereigniszeit 4660 minus Ereigniszeit des Öffnens).
/// Die ProcessId ist Pflichtbestandteil des Schlüssels: gleichnamige Prozesse (z. B. zwei explorer.exe
/// desselben Benutzers) können dieselbe HandleId vergeben.
/// Wiederverwendung eines Handles: ein neues 4656 überschreibt den Eintrag; ein 4660 oder
/// <see cref="Close"/> (Event 4658) entfernt ihn.
/// Nicht threadsicher; der Aufrufer (Windows-Quelladapter bzw. Pipeline) synchronisiert.
/// </summary>
public sealed class HandleTracker
{
    private readonly TimeSpan _lifetime;

    // null = Grabstein nach Close/4660 (LruCache kennt kein Entfernen; wird per LRU verdrängt).
    private readonly LruCache<HandleKey, OpenHandle?> _handles;

    private long _unresolved;

    /// <summary>Erzeugt einen Tracker.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Lebensdauer oder Kapazität ≤ 0.</exception>
    public HandleTracker(HandleTrackerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.EntryLifetime, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Capacity);
        _lifetime = options.EntryLifetime;
        _handles = new LruCache<HandleKey, OpenHandle?>(options.Capacity);
    }

    /// <summary>Anzahl nicht zuordenbarer 4660 seit Start (Metrik).</summary>
    public long UnresolvedCount => Interlocked.Read(ref _unresolved);

    /// <summary>Anzahl belegter Cache-Plätze (inkl. Grabsteine), höchstens die Kapazität.</summary>
    public int Count => _handles.Count;

    /// <summary>Verarbeitet ein geparstes Dateisystem-Ereignis in Log-Reihenfolge.</summary>
    public HandleTrackResult Track(FileAccessParsed parsed)
    {
        ArgumentNullException.ThrowIfNull(parsed);
        var key = HandleKey.From(parsed.HandleId, parsed.ProcessId, parsed.ProcessName, parsed.Event.Subject.Sid);

        if (parsed.Event.EventId != 4660)
        {
            if (!string.IsNullOrEmpty(parsed.Event.ObjectName))
                _handles.Set(key, new OpenHandle(parsed.Event.ObjectName, parsed.ObjectType, parsed.Event.Timestamp));
            return new HandlePassedThrough(parsed);
        }

        if (!_handles.TryGet(key, out var open) || open is null)
            return Unresolved(parsed, "Kein vorausgehendes 4656/4663 für dieses Handle");

        // Handle ist nach der Löschung verbraucht; ein späteres 4660 darf nicht mehr darauf zeigen.
        _handles.Set(key, null);

        if (parsed.Event.Timestamp - open.LastSeen > _lifetime)
            return Unresolved(parsed, "Handle-Eintrag abgelaufen");

        return new HandleDeleteResolved(parsed with
        {
            Event = parsed.Event with { ObjectName = open.ObjectName },
            ObjectType = open.ObjectType,
        });
    }

    /// <summary>Schließt ein Handle (Event 4658), damit eine spätere Wiederverwendung nicht falsch zugeordnet wird.</summary>
    public void Close(string handleId, ulong? processId, string? processName, string subjectSid)
    {
        var key = HandleKey.From(handleId, processId, processName, subjectSid);
        if (_handles.TryGet(key, out var open) && open is not null)
            _handles.Set(key, null);
    }

    private HandleDeleteUnresolved Unresolved(FileAccessParsed parsed, string reason)
    {
        Interlocked.Increment(ref _unresolved);
        return new HandleDeleteUnresolved(parsed, reason);
    }

    private sealed record OpenHandle(string ObjectName, string? ObjectType, DateTime LastSeen);

    private readonly record struct HandleKey(string HandleId, ulong? ProcessId, string ProcessName, string Sid)
    {
        public static HandleKey From(string handleId, ulong? processId, string? processName, string sid) =>
            new(handleId.ToLowerInvariant(), processId, (processName ?? string.Empty).ToLowerInvariant(), sid.ToUpperInvariant());
    }
}

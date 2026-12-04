namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>Zeitparameter der Korrelation (Spec 3b.4, 3b.12).</summary>
/// <param name="CorrelationWindowMs">Maximaler Zeitabstand ±ms zwischen FSW- und Security-Event.</param>
/// <param name="CorrelationGraceMs">Wartezeit ab Eingang, nach der ein ungepaartes Event als Fallback emittiert wird.</param>
public sealed record CorrelatorOptions(int CorrelationWindowMs = 2000, int CorrelationGraceMs = 8000);

/// <summary>
/// Umgang mit ungepaarten Lese-Ereignissen (#57). Die Freigaben-SACL überwacht ListDirectory auf Ordnern, damit
/// <c>mkdir</c> einen Benutzernachweis hat; jedes Durchsuchen erzeugt dadurch ebenfalls Lese-Ereignisse. Ungepaart
/// werden Lese-Ereignisse auf Ordnern deshalb immer verworfen, auf Dateien nur, wenn die Freigabe keine
/// Lese-Überwachung (<c>EnableReadAuditing</c>) hat.
/// </summary>
/// <remarks>
/// Die Ordner-Eigenschaft wird beim Eingang des Ereignisses bestimmt, nicht beim Verwerfen, und ein Lesen bleibt
/// erhalten, wenn der Pfad im Zeitraum angelegt, gelöscht oder umbenannt wurde (sonst ließe sich ein Dateilesen durch
/// Austausch gegen einen gleichnamigen Ordner unterdrücken). Im Zweifel bleibt das Lesen erhalten.
/// </remarks>
/// <param name="ReadAuditingEnabled">Ob die Freigabe des kanonischen Pfads Lesezugriffe erfasst; im Zweifel <c>true</c>.</param>
/// <param name="IsDirectory">Ob der Objektpfad des Security-Ereignisses ein Ordner ist; im Zweifel <c>false</c>.</param>
public sealed record UnpairedReadPolicy(Func<string, bool> ReadAuditingEnabled, Func<string, bool> IsDirectory);

/// <summary>
/// Verknüpft FileSystemWatcher-Events (Pfad, kein Benutzer) mit Security-Log-Events (Benutzer, verzögert).
/// </summary>
public interface ICorrelator
{
    /// <summary>Nimmt ein bereits zusammengefasstes FSW-Event auf.</summary>
    void AddFsEvent(LogicalFsEvent e);

    /// <summary>Nimmt ein Security-Event auf; auch nicht dekodierbare Zugriffe werden nach Grace emittiert.</summary>
    void AddSecurityEvent(SecurityAuditEvent e);

    /// <summary>Liefert alle fertig korrelierten oder abgelaufenen Events, nach Zeitstempel sortiert.</summary>
    IReadOnlyList<CorrelatedEvent> Drain();

    /// <summary>
    /// Emittiert beim geordneten Herunterfahren sofort alle offenen Ereignisse ohne Fenster- und Grace-Wartezeit:
    /// paarbare werden wie bei <see cref="Drain"/> gepaart, alle übrigen mit Fallback-Zuordnung
    /// (<see cref="AttributionState.NoSubject"/> bzw. <see cref="AttributionState.NoFsEvent"/>).
    /// Jedes Ereignis wird genau einmal emittiert; danach ist der Korrelator leer.
    /// </summary>
    IReadOnlyList<CorrelatedEvent> FlushAll();

    /// <summary>Anzahl offener FSW- und Security-Ereignisse (nur im Speicher gehalten).</summary>
    int PendingCount { get; }

    /// <summary>
    /// Meldet eine bestätigte Lücke im Security-Log (Spec 3b.7). Die Zuordnung ändert sich dadurch nicht:
    /// FSW-Ereignisse warten weiter die normale Grace-Periode, gepaarte werden normal gepaart. Nur
    /// ungepaarte Ereignisse (<see cref="AttributionState.NoSubject"/>) im Zeitfenster (± Korrelationsfenster)
    /// werden zusätzlich mit <see cref="CorrelatedEvent.SecurityGap"/> gekennzeichnet, nie verworfen.
    /// Das Fenster verfällt, sobald das Lesen des Protokolls darüber hinaus ist. Standardmäßig wirkungslos.
    /// </summary>
    void MarkSecurityGap(DateTime from, DateTime to)
    {
    }

    /// <summary>
    /// Bisher verworfene Änderungszeit-Meldungen auf Ordnern ohne Attribut-/ACL-Nachweis (#50), monoton steigend;
    /// nur bei bestätigter Abdeckung durch das Security-Log. Standardmäßig 0.
    /// </summary>
    long DroppedDirectoryTimestampUpdates => 0;

    /// <summary>
    /// Bisher verworfene ungepaarte Lese-Ereignisse (#57: Auflisten von Ordnern, Lesen ohne Lese-Überwachung), monoton
    /// steigend. Standardmäßig 0.
    /// </summary>
    long DroppedUnpairedReads => 0;
}

/// <summary>
/// Gierige Paarung je kanonischem Pfad (Spec 3b.4). Ein FSW-Event wird erst gepaart, wenn es mindestens
/// ein Korrelationsfenster lang gewartet hat, damit konkurrierende Security-Events (Kollisionen) sichtbar sind.
/// Die Grace-Periode wird ab Eingang gemessen, nicht ab Quellzeitstempel, weil beide Quellen
/// unterschiedliche Verzögerungen haben.
/// </summary>
public sealed class Correlator(
    IPathNormalizer normalizer,
    IActionDecoder decoder,
    CorrelatorOptions options,
    TimeProvider clock,
    UnpairedReadPolicy? reads = null) : ICorrelator
{
    private const int PermissionChangeEventId = 4670;
    private const int DeleteEventId = 4660;
    private const int MaxGapWindows = 256;
    private const int HandleRequestEventId = 4656;
    private const int ObjectAccessEventId = 4663;

    // Zugriffe am Elternordner, die eine Kindoperation belegen (Anlegen einer Datei bzw. eines Unterordners)
    private const AccessMaskFlags ChildCreation = AccessMaskFlags.WriteData | AccessMaskFlags.AppendData;

    // Nachweis einer echten Ordneränderung (nicht nur Änderungszeit durch Kindoperationen)
    private const AccessMaskFlags MetadataWrite = AccessMaskFlags.WriteAttributes | AccessMaskFlags.WriteEa;

    // Zugriffe, die das Objekt selbst verändern (neben Kindoperationen)
    private const AccessMaskFlags ObjectWrite = MetadataWrite | AccessMaskFlags.Delete | AccessMaskFlags.WriteDac
                                                | AccessMaskFlags.WriteOwner;

    // ListDirectory 0x1 | ReadEa 0x8 | Traverse 0x20 | ReadAttributes 0x80 | SYNCHRONIZE 0x100000 (#57)
    private const uint DirectoryOpenMask = 0x1 | 0x8 | 0x20 | 0x80 | 0x100000;

    // Zuordnung nur über den Elternordner ist ein mittelbarer Nachweis und wird geringer gewichtet
    private const double ParentEvidenceFactor = 0.8;

    private readonly Lock _lock = new();
    private long _droppedDirectoryUpdates;
    private long _droppedReads;
    private readonly List<PendingFs> _fs = [];
    private readonly List<PendingSec> _sec = [];
    private readonly List<(DateTime From, DateTime To)> _gaps = [];
    private readonly Dictionary<string, DateTime> _replaced = new(StringComparer.Ordinal);
    private readonly TimeSpan _window = TimeSpan.FromMilliseconds(options.CorrelationWindowMs);
    private readonly TimeSpan _grace = TimeSpan.FromMilliseconds(options.CorrelationGraceMs);

    /// <inheritdoc />
    public void AddFsEvent(LogicalFsEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        var keys = e.OldPath is null ? [e.CanonicalPath] : new[] { e.CanonicalPath, normalizer.Canonical(e.OldPath) };
        var parent = CreatesName(e.Action) ? ParentOf(e.CanonicalPath) : null;
        var now = Now();
        lock (_lock)
        {
            _fs.Add(new PendingFs(e, keys, parent, now));
            // Pfade, deren Objekt angelegt, gelöscht oder ersetzt wurde: Ordner-Eigenschaft dort unsicher (#57)
            if (e.Action != FileAction.Update && reads is not null)
                foreach (var k in keys)
                    _replaced[k] = now;
        }
    }

    /// <inheritdoc />
    public void AddSecurityEvent(SecurityAuditEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        var action = e.EventId == PermissionChangeEventId
            ? FileAction.PermissionChange
            : decoder.Map(e.AccessMask, existedBefore: true, isDeleteEvent: e.EventId == DeleteEventId);
        var key = normalizer.Canonical(e.ObjectName);
        // Ordner-Eigenschaft beim Eingang festhalten (#57, nicht erst beim Verwerfen: TOCTOU)
        var directory = action == FileAction.Read && reads is { } policy && policy.IsDirectory(e.ObjectName);
        var pending = new PendingSec(e, key, action, Now(), directory);
        lock (_lock)
            _sec.Add(pending);
    }

    /// <inheritdoc />
    public void MarkSecurityGap(DateTime from, DateTime to)
    {
        lock (_lock)
        {
            _gaps.Add((from - _window, to + _window));
            if (_gaps.Count > MaxGapWindows)
                _gaps.RemoveAt(0);
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<CorrelatedEvent> Drain() => Emit(force: false);

    /// <inheritdoc />
    public IReadOnlyList<CorrelatedEvent> FlushAll() => Emit(force: true);

    /// <inheritdoc />
    public long DroppedDirectoryTimestampUpdates => Interlocked.Read(ref _droppedDirectoryUpdates);

    /// <inheritdoc />
    public long DroppedUnpairedReads => Interlocked.Read(ref _droppedReads);

    /// <inheritdoc />
    public int PendingCount
    {
        get
        {
            lock (_lock)
                return _fs.Count + _sec.Count;
        }
    }

    /// <summary>
    /// Paart und emittiert fällige Ereignisse; mit <paramref name="force"/> gelten alle Wartezeiten als abgelaufen.
    /// </summary>
    private List<CorrelatedEvent> Emit(bool force)
    {
        var now = Now();
        var result = new List<CorrelatedEvent>();

        lock (_lock)
        {
            var expiry = now - _grace;
            _gaps.RemoveAll(g => g.To < expiry);
            foreach (var k in _replaced.Where(r => r.Value < expiry - _grace).Select(r => r.Key).ToList())
                _replaced.Remove(k);

            foreach (var fs in _fs.OrderBy(f => f.Event.Timestamp).ToList())
            {
                var candidates = _sec
                    .Where(s => fs.Keys.Contains(s.Key, StringComparer.Ordinal)
                                && InWindow(fs, s)
                                && IsCompatible(fs.Event, s))
                    .OrderBy(s => s.Event.Timestamp)
                    .ToList();
                var viaParent = candidates.Count == 0;
                if (viaParent)
                    candidates = ChildCreationsInParent(fs).ToList();

                if (candidates.Count > 0 && (force || now - fs.Arrival >= _window))
                {
                    var (paired, consumed) = viaParent ? PairViaParent(fs, candidates) : PairOwn(fs, candidates);
                    result.Add(paired);
                    _fs.Remove(fs);
                    _sec.RemoveAll(consumed.Contains);
                }
                else if (candidates.Count == 0 && (force || now - fs.Arrival >= _grace))
                {
                    _fs.Remove(fs);
                    var inGap = InGap(fs.Event.Timestamp);
                    // Änderungszeit eines Ordners durch Kindoperationen: kein eigenes Ereignis (#50). Nur bei bestätigter
                    // Abdeckung verwerfen – in einer Lücke fehlt der Attribut-/ACL-Nachweis womöglich nur deshalb
                    if (IsDirectoryTimestampOnly(fs.Event) && !inGap)
                        Interlocked.Increment(ref _droppedDirectoryUpdates);
                    else
                        result.Add(Unattributed(fs.Event, inGap));
                }
            }

            foreach (var sec in _sec.Where(s => force || now - s.Arrival >= _grace).ToList())
            {
                _sec.Remove(sec);
                if (IsDroppedRead(sec))
                    Interlocked.Increment(ref _droppedReads);
                else
                    result.Add(WithoutFsEvent(sec));
            }
        }

        return result.OrderBy(e => e.Timestamp).ToList();
    }

    /// <summary>
    /// Ungepaartes Lesen ohne Ledger-Zeile (#57): ohne Lese-Überwachung der Freigabe immer, sonst auf Ordnern (Auflisten).
    /// Ohne <see cref="UnpairedReadPolicy"/> bleibt jedes Lesen erhalten.
    /// </summary>
    private bool IsDroppedRead(PendingSec sec) =>
        sec.Action == FileAction.Read
        && reads is { } policy
        && (!policy.ReadAuditingEnabled(sec.Key)
            || (sec.DirectoryOnArrival && IsDirectoryOpenOnly(sec.Event.AccessMask) && !ReplacedNear(sec)));

    /// <summary>
    /// Reine Ordner-Öffnung zum Auflisten (gemessen bei mkdir: <c>0x100081</c>): nur ListDirectory, Traverse, ReadEa,
    /// ReadAttributes und SYNCHRONIZE. Mehr Rechte (z. B. READ_CONTROL wie beim Dateilesen) gelten nicht als Auflisten.
    /// Ohne Lese-Überwachung der Freigabe entscheidet die Maske nicht: Die SACL überwacht Lesen dort nur an Ordnern.
    /// </summary>
    private static bool IsDirectoryOpenOnly(uint mask) => (mask & ~DirectoryOpenMask) == 0;

    /// <summary>Der Pfad wurde zwischen (Eingang − Nachlaufzeit) und jetzt angelegt, gelöscht oder umbenannt.</summary>
    private bool ReplacedNear(PendingSec sec) =>
        _replaced.TryGetValue(sec.Key, out var on) && on >= sec.Arrival - _grace;

    private bool InWindow(PendingFs fs, PendingSec s) => (s.Event.Timestamp - fs.Event.Timestamp).Duration() <= _window;

    /// <summary>
    /// Paarung mit Ereignissen am eigenen Pfad. Der Zugriff desselben Benutzers am Elternordner wird mitverbraucht,
    /// aber nur, wenn keine andere offene Anlage im selben Ordner ohne eigenes Ereignis ihn braucht (Geschwister haben
    /// Vorrang, sonst bliebe deren Benutzer unbelegt).
    /// </summary>
    private (CorrelatedEvent Paired, List<PendingSec> Consumed) PairOwn(PendingFs fs, List<PendingSec> candidates)
    {
        var sid = candidates[0].Event.Subject.Sid;
        var absorbed = ChildCreationsInParent(fs).Where(s => SameSid(s, sid) && !NeededBySibling(fs, s));
        var consumed = candidates.Concat(OnePerEventId(absorbed)).ToList();
        return (Pair(fs.Event, candidates) with { SourceRecords = Records(consumed) }, consumed);
    }

    /// <summary>Eine andere offene Anlage im selben Elternordner ohne eigenes Ereignis könnte den Zugriff nutzen.</summary>
    private bool NeededBySibling(PendingFs fs, PendingSec access) => _fs.Exists(o =>
        !ReferenceEquals(o, fs)
        && o.Parent is not null
        && string.Equals(o.Parent, fs.Parent, StringComparison.Ordinal)
        && InWindow(o, access)
        && !HasOwnCandidates(o));

    private bool HasOwnCandidates(PendingFs fs) =>
        _sec.Exists(s => fs.Keys.Contains(s.Key, StringComparer.Ordinal) && InWindow(fs, s) && IsCompatible(fs.Event, s));

    /// <summary>
    /// Anlage ohne Ereignis am eigenen Pfad (typisch für Ordner: Windows protokolliert AddSubdirectory am Elternordner).
    /// Mittelbarer Nachweis: <see cref="AttributionState.Inferred"/> statt <see cref="AttributionState.Matched"/>.
    /// Mehrere Benutzer am Elternordner im Fenster ergeben <see cref="AttributionState.Ambiguous"/>; verbraucht wird nur
    /// der Zugriff des zugeordneten Benutzers (je Ereignis-ID einer), die übrigen gehören zu Geschwister-Anlagen.
    /// </summary>
    private (CorrelatedEvent Paired, List<PendingSec> Consumed) PairViaParent(PendingFs fs, List<PendingSec> candidates)
    {
        var sid = candidates[0].Event.Subject.Sid;
        var consumed = OnePerEventId(candidates.Where(s => SameSid(s, sid))).ToList();
        var paired = Pair(fs.Event, candidates);
        return (paired with
        {
            AttributionState = paired.AttributionState == AttributionState.Matched ? AttributionState.Inferred : paired.AttributionState,
            CorrelationConfidence = paired.CorrelationConfidence * ParentEvidenceFactor,
            SourceRecords = Records(consumed),
        }, consumed);
    }

    /// <summary>Zugriffe am Elternordner, die das Anlegen eines Namens darin belegen (nur für Create/Move/Rename).</summary>
    private IEnumerable<PendingSec> ChildCreationsInParent(PendingFs fs) => fs.Parent is null
        ? []
        : _sec.Where(s => string.Equals(s.Key, fs.Parent, StringComparison.Ordinal)
                          && s.Event.EventId is HandleRequestEventId or ObjectAccessEventId
                          && ((AccessMaskFlags)s.Event.AccessMask & ChildCreation) != 0
                          && ((AccessMaskFlags)s.Event.AccessMask & AccessMaskFlags.Delete) == 0
                          && InWindow(fs, s))
            .OrderBy(s => s.Event.Timestamp);

    /// <summary>Eine Operation erzeugt höchstens ein 4656 (Handle-Anforderung) und ein 4663 (Zugriff).</summary>
    private static IEnumerable<PendingSec> OnePerEventId(IEnumerable<PendingSec> ordered) =>
        ordered.GroupBy(s => s.Event.EventId).Select(g => g.First());

    private static bool SameSid(PendingSec s, string sid) => string.Equals(s.Event.Subject.Sid, sid, StringComparison.OrdinalIgnoreCase);

    private static bool CreatesName(FileAction action) => action is FileAction.Create or FileAction.Move or FileAction.Rename;

    private static bool IsDirectoryTimestampOnly(LogicalFsEvent fs) => fs.IsDirectory && fs.Action == FileAction.Update;

    private static string? ParentOf(string canonicalPath)
    {
        var i = canonicalPath.TrimEnd('\\').LastIndexOf('\\');
        return i <= 0 ? null : canonicalPath[..i];
    }

    private bool InGap(DateTime timestamp) => _gaps.Exists(g => timestamp >= g.From && timestamp <= g.To);

    private CorrelatedEvent Pair(LogicalFsEvent fs, List<PendingSec> candidates)
    {
        var earliest = candidates[0];
        var subjects = candidates.Select(c => c.Event.Subject).DistinctBy(s => s.Sid, StringComparer.OrdinalIgnoreCase).ToList();
        var action = earliest.Action == FileAction.PermissionChange ? FileAction.PermissionChange : fs.Action;

        if (subjects.Count == 1)
        {
            var skew = (earliest.Event.Timestamp - fs.Timestamp).Duration();
            var confidence = 1.0 - 0.5 * skew / _window;
            return Build(fs, action, earliest.Event.Subject, AttributionState.Matched, confidence, [])
                with { SourceRecords = Records(candidates) };
        }

        // Kollision: frühestes Subjekt gewinnt, alle Kandidaten werden offengelegt (nie still raten)
        return Build(fs, action, earliest.Event.Subject, AttributionState.Ambiguous, 1.0 / subjects.Count, subjects)
            with { SourceRecords = Records(candidates) };
    }

    /// <summary>RecordIds der verbrauchten Security-Ereignisse; <c>null</c>, wenn keines eine trägt.</summary>
    private static List<SecurityRecordRef>? Records(IEnumerable<PendingSec> consumed)
    {
        var refs = consumed
            .Where(c => c.Event.RecordId is not null)
            .Select(c => new SecurityRecordRef(c.Event.RecordId!.Value, c.Event.Timestamp))
            .OrderBy(r => r.RecordId)
            .ToList();
        return refs.Count == 0 ? null : refs;
    }

    private static CorrelatedEvent Unattributed(LogicalFsEvent fs, bool inGap) =>
        Build(fs, fs.Action, null, AttributionState.NoSubject, 0.0, []) with { SecurityGap = inGap };

    private static CorrelatedEvent WithoutFsEvent(PendingSec sec) =>
        new(sec.Key, sec.Event.ObjectName, sec.Action, sec.Event.Timestamp, null, sec.Event.Subject,
            AttributionState.NoFsEvent, 0.5, [], SourceRecords: Records([sec]));

    private static CorrelatedEvent Build(LogicalFsEvent fs, FileAction action, SubjectIdentity? subject,
        AttributionState state, double confidence, IReadOnlyList<SubjectIdentity> candidates) =>
        new(fs.CanonicalPath, fs.DisplayPath, action, fs.Timestamp, fs.OldPath, subject, state, confidence, candidates,
            fs.Recovered);

    /// <summary>
    /// Welche Security-Ereignisse zu einem FSW-Ereignis passen. Änderungen an Ordnern nur mit Attribut- oder
    /// ACL-Nachweis; Schreibzugriffe am Ordner belegen Kindoperationen, nicht eine Änderung des Ordners (#50).
    /// </summary>
    private static bool IsCompatible(LogicalFsEvent fs, PendingSec sec)
    {
        var mask = (AccessMaskFlags)sec.Event.AccessMask;
        if (IsDirectoryTimestampOnly(fs))
            return sec.Action == FileAction.PermissionChange || (mask & MetadataWrite) != 0;
        // Am Ordner selbst belegt AddFile/AddSubdirectory das Anlegen eines Kindes, nicht den Ordner
        if (fs.IsDirectory && (mask & ChildCreation) != 0 && (mask & ~ChildCreation & ObjectWrite) == 0)
            return false;
        // mkdir öffnet den neuen Ordner nur mit ListDirectory; das Lesen am Ordner selbst belegt dessen Anlage (#57).
        // Nur live: Nachgetragene Anlagen tragen die Änderungszeit des Ordners, ein Lesen in deren Nähe belegt nichts
        if (fs.IsDirectory && fs.Action == FileAction.Create && sec.Action == FileAction.Read)
            return !fs.Recovered;
        return IsCompatible(fs.Action, sec.Action);
    }

    /// <summary>Welche dekodierte Security-Aktion zu welcher FSW-Aktion passt.</summary>
    private static bool IsCompatible(FileAction fsAction, FileAction secAction) => secAction switch
    {
        // Umbenennen/Verschieben erfordert DELETE-Zugriff auf das Quellobjekt
        FileAction.Delete => fsAction is FileAction.Delete or FileAction.Rename or FileAction.Move,
        FileAction.Create or FileAction.Update => fsAction is FileAction.Create or FileAction.Update,
        FileAction.PermissionChange => fsAction is FileAction.Update,
        FileAction.Read => fsAction is FileAction.Read,
        _ => false,
    };

    private DateTime Now() => clock.GetUtcNow().UtcDateTime;

    /// <param name="Parent">Kanonischer Elternordner bei Create/Move/Rename, sonst <c>null</c>.</param>
    private sealed record PendingFs(LogicalFsEvent Event, string[] Keys, string? Parent, DateTime Arrival);

    /// <param name="DirectoryOnArrival">Lesen an einem Pfad, der beim Eingang ein Ordner war (#57).</param>
    private sealed record PendingSec(SecurityAuditEvent Event, string Key, FileAction Action, DateTime Arrival,
        bool DirectoryOnArrival = false);
}

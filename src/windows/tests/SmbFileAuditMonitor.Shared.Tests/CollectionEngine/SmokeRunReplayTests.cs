using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Nachgestellter Rauchtest-Lauf von UTIL01 (20261022-151644, #49/#50) durch Coalescer und Korrelator:
/// mkdir _smoke\RUN, Set-Content, Add-Content, Rename-Item, mkdir ordner + Move-Item, Remove-Item.
/// FSW- und Security-Ereignisse wie unter Windows (Zugriffe zum Anlegen am Elternordner, Änderungszeit-Meldungen der
/// Ordner, teils verzögert), ohne echten FileSystemWatcher.
/// </summary>
public class SmokeRunReplayTests
{
    private const string Share = @"D:\Shares\Finance";
    private const string Smoke = Share + @"\_smoke";
    private const string Run = Smoke + @"\RUN";
    private const string Ordner = Run + @"\ordner";
    private const string Datei = Run + @"\rauchtest.txt";
    private const string Umbenannt = Run + @"\rauchtest-umbenannt.txt";
    private const string Verschoben = Ordner + @"\rauchtest-verschoben.txt";

    private const uint AddFile = 0x2;
    private const uint AddSubdirectory = 0x4;
    private const uint Delete = 0x10000;

    private static readonly DateTime T0 = new(2026, 10, 22, 13, 16, 44, DateTimeKind.Utc);
    private static readonly SubjectIdentity Tester = new("S-1-5-21-1-2-3-500", @"LAB\Administrator");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly EventCoalescer _coalescer;
    private readonly Correlator _correlator;
    private readonly List<CorrelatedEvent> _ledger = [];

    public SmokeRunReplayTests()
    {
        var normalizer = new PathNormalizer(new Dictionary<string, string>());
        var existence = new Existence([Smoke, Run, Ordner]);
        // Dieselbe Datei-ID über Anlegen, Umbenennen und Verschieben
        var identities = new Identities(new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase)
        {
            [Datei] = 42, [Umbenannt] = 42, [Verschoben] = 42,
        });
        _coalescer = new EventCoalescer(normalizer, existence, new CoalescerOptions(), _clock, null, identities);
        _correlator = new Correlator(normalizer, new ActionDecoder(), new CorrelatorOptions(), _clock);
    }

    private static RawFsEvent Fs(int ms, FsChangeKind kind, string path, string? oldPath = null) =>
        new(path, kind, T0.AddMilliseconds(ms), oldPath);

    private static SecurityAuditEvent Sec(int ms, string path, uint mask, int eventId = 4663) =>
        new(eventId, path, mask, Tester, T0.AddMilliseconds(ms));

    /// <summary>Schritte im Abstand von 5 s wie im Skript; Ereignisse treffen zur Ereigniszeit ein.</summary>
    private static IEnumerable<(int Ms, RawFsEvent[] Fs, SecurityAuditEvent[] Sec)> Lauf() =>
    [
        // 1. mkdir _smoke\RUN (-Force legt beide Ebenen an)
        (0, [Fs(0, FsChangeKind.Created, Smoke), Fs(1, FsChangeKind.Created, Run)],
            [Sec(0, Share, AddSubdirectory), Sec(1, Smoke, AddSubdirectory)]),
        // 2. Set-Content
        (5000, [Fs(5000, FsChangeKind.Created, Datei), Fs(5001, FsChangeKind.Changed, Datei), Fs(5002, FsChangeKind.Changed, Run)],
            [Sec(5000, Run, AddFile), Sec(5000, Datei, AddFile)]),
        // 3. Add-Content
        (10000, [Fs(10000, FsChangeKind.Changed, Datei)], [Sec(10000, Datei, AddSubdirectory)]),
        // 4. Rename-Item
        (15000, [Fs(15000, FsChangeKind.Renamed, Umbenannt, Datei), Fs(15001, FsChangeKind.Changed, Run)],
            [Sec(15000, Datei, Delete), Sec(15000, Run, AddFile)]),
        // 5a. mkdir ordner
        (20000, [Fs(20000, FsChangeKind.Created, Ordner), Fs(20001, FsChangeKind.Changed, Run)],
            [Sec(20000, Run, AddSubdirectory)]),
        // 5b. Move-Item in den Unterordner (mit neuem Namen)
        (25000,
            [
                Fs(25000, FsChangeKind.Deleted, Umbenannt), Fs(25001, FsChangeKind.Created, Verschoben),
                Fs(25002, FsChangeKind.Changed, Ordner), Fs(25003, FsChangeKind.Changed, Run),
            ],
            [Sec(25000, Umbenannt, Delete), Sec(25000, Ordner, AddFile)]),
        // 6. Remove-Item
        (30000, [Fs(30000, FsChangeKind.Deleted, Verschoben), Fs(30001, FsChangeKind.Changed, Ordner)],
            [Sec(30000, Verschoben, Delete), Sec(30000, Verschoben, 0, eventId: 4660)]),
        // Verzögerte Änderungszeit-Meldungen der übergeordneten Ordner
        (31000, [Fs(31000, FsChangeKind.Changed, Smoke), Fs(31001, FsChangeKind.Changed, Run)], []),
    ];

    private void Tick()
    {
        foreach (var e in _coalescer.Flush())
            _correlator.AddFsEvent(e);
        _ledger.AddRange(_correlator.Drain());
    }

    private void AdvanceTo(int ms)
    {
        while (_clock.GetUtcNow().UtcDateTime < T0.AddMilliseconds(ms))
        {
            _clock.Advance(TimeSpan.FromMilliseconds(250));
            Tick();
        }
    }

    [Fact]
    public void Rauchtest_JedeOperationGenauEinmalMitBenutzer_OhneOrdnerRauschen()
    {
        foreach (var (ms, fs, sec) in Lauf())
        {
            AdvanceTo(ms);
            foreach (var e in fs.SelectMany(_coalescer.Push))
                _correlator.AddFsEvent(e);
            foreach (var s in sec)
                _correlator.AddSecurityEvent(s);
        }
        AdvanceTo(60_000);

        Assert.Equal(
        [
            (FileAction.Create, Smoke, (string?)null),
            (FileAction.Create, Run, null),
            (FileAction.Create, Datei, null),
            (FileAction.Update, Datei, null),
            (FileAction.Rename, Umbenannt, Datei),
            (FileAction.Create, Ordner, null),
            (FileAction.Move, Verschoben, Umbenannt),
            (FileAction.Delete, Verschoben, null),
        ], _ledger.Select(e => (e.Action, e.DisplayPath, e.OldPath)));
        // Ordner-Anlagen sind nur über den Elternordner belegt: Inferred, alles andere Matched
        Assert.Equal(
            [
                AttributionState.Inferred, AttributionState.Inferred, AttributionState.Matched, AttributionState.Matched,
                AttributionState.Matched, AttributionState.Inferred, AttributionState.Matched, AttributionState.Matched,
            ],
            _ledger.Select(e => e.AttributionState));
        Assert.All(_ledger, e => Assert.Equal(Tester, e.Subject));
        Assert.Equal(0, _correlator.PendingCount);
        Assert.Equal(0, _coalescer.PendingCount);
    }

    private sealed class Existence(string[] directories) : IPathExistence
    {
        public bool Exists(string path) => false;

        public bool IsDirectory(string path) => directories.Contains(path, StringComparer.OrdinalIgnoreCase);
    }

    private sealed class Identities(Dictionary<string, ulong> ids) : IFileIdentityProvider
    {
        public bool TryGetIdentity(string path, out FileIdentity identity)
        {
            identity = default;
            if (!ids.TryGetValue(path, out var id))
                return false;
            identity = new FileIdentity(1, id, 1);
            return true;
        }
    }
}

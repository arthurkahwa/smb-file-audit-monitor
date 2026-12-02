using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Tabellen- und Sequenztests für Coalescing und Temp-Rename-Erkennung (Spec 3b.3).
/// </summary>
public class EventCoalescerTests
{
    private const int WindowMs = 750;
    private const string Dir = @"D:\Shares\Finance\";
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly FakeExistence _existence = new();
    private readonly FakeIdentities _identities = new();
    private readonly EventCoalescer _sut;

    public EventCoalescerTests()
    {
        _sut = new EventCoalescer(
            new PathNormalizer(new Dictionary<string, string>()),
            _existence,
            new CoalescerOptions { CoalesceWindowMs = WindowMs },
            _clock);
    }

    private static RawFsEvent Raw(FsChangeKind kind, string name, int ms, string? oldName = null) =>
        new(Dir + name, kind, T0.AddMilliseconds(ms), oldName is null ? null : Dir + oldName);

    private List<LogicalFsEvent> PushAll(params RawFsEvent[] events) => events.SelectMany(_sut.Push).ToList();

    private List<LogicalFsEvent> FlushAfter(int ms)
    {
        _clock.Advance(TimeSpan.FromMilliseconds(ms));
        return _sut.Flush().ToList();
    }

    // ------------------------------------------------------------------ Fenster

    public static TheoryData<string, FsChangeKind[], FileAction> Zusammenfassungen => new()
    {
        { "Speichern neu", [FsChangeKind.Created, FsChangeKind.Changed, FsChangeKind.Changed], FileAction.Create },
        { "nur Ändern", [FsChangeKind.Changed, FsChangeKind.Changed], FileAction.Update },
        { "Anlegen und Löschen", [FsChangeKind.Created, FsChangeKind.Deleted], FileAction.Delete },
        { "Ändern und Löschen", [FsChangeKind.Changed, FsChangeKind.Deleted], FileAction.Delete },
        { "Löschen", [FsChangeKind.Deleted], FileAction.Delete },
    };

    [Theory]
    [MemberData(nameof(Zusammenfassungen))]
    public void EreignisseImFenster_WerdenZurHoechstenAbsichtZusammengefasst(
        string szenario, FsChangeKind[] kinds, FileAction expected)
    {
        Assert.Empty(PushAll(kinds.Select((k, i) => Raw(k, "report.xlsx", i * 100)).ToArray()));

        var e = Assert.Single(FlushAfter(WindowMs));
        Assert.Equal(expected, e.Action);
        Assert.Equal(T0, e.Timestamp);
        Assert.Equal(@"d:\shares\finance\report.xlsx", e.CanonicalPath);
        Assert.Equal(Dir + "report.xlsx", e.DisplayPath);
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    [Fact]
    public void VorFensterende_WirdNichtsEmittiert()
    {
        PushAll(Raw(FsChangeKind.Changed, "a.txt", 0));

        Assert.Empty(FlushAfter(WindowMs - 1));
        Assert.Single(FlushAfter(1));
    }

    [Fact]
    public void EreignisNachFensterende_SchliesstAltesFensterBeimPush()
    {
        PushAll(Raw(FsChangeKind.Created, "a.txt", 0));

        var closed = PushAll(Raw(FsChangeKind.Changed, "a.txt", WindowMs + 10));

        Assert.Equal(FileAction.Create, Assert.Single(closed).Action);
        Assert.Equal(FileAction.Update, Assert.Single(FlushAfter(WindowMs * 3)).Action);
    }

    [Fact]
    public void PushSchliesstAuchFensterAndererPfade()
    {
        PushAll(Raw(FsChangeKind.Changed, "a.txt", 0));

        var closed = PushAll(Raw(FsChangeKind.Changed, "b.txt", WindowMs + 1));

        Assert.Equal(Dir + "a.txt", Assert.Single(closed).DisplayPath);
    }

    [Fact]
    public void VerschiedenePfade_SindUnabhaengig()
    {
        PushAll(Raw(FsChangeKind.Created, "a.txt", 0), Raw(FsChangeKind.Deleted, "b.txt", 10));

        var events = FlushAfter(WindowMs * 2);
        Assert.Equal(2, events.Count);
        Assert.Contains(events, e => e.Action == FileAction.Create && e.DisplayPath.EndsWith("a.txt", StringComparison.Ordinal));
        Assert.Contains(events, e => e.Action == FileAction.Delete && e.DisplayPath.EndsWith("b.txt", StringComparison.Ordinal));
    }

    [Fact]
    public void GrossKleinschreibung_GleicherPfad_EinEreignis()
    {
        PushAll(Raw(FsChangeKind.Changed, "Report.xlsx", 0), Raw(FsChangeKind.Changed, "REPORT.XLSX", 100));

        Assert.Single(FlushAfter(WindowMs * 2));
    }

    // ------------------------------------------------------------------ Umbenennen

    [Fact]
    public void EinfachesUmbenennen_RenameMitAltemPfad()
    {
        PushAll(Raw(FsChangeKind.Renamed, "neu.docx", 0, oldName: "alt.docx"));

        var e = Assert.Single(FlushAfter(WindowMs));
        Assert.Equal(FileAction.Rename, e.Action);
        Assert.Equal(Dir + "alt.docx", e.OldPath);
        Assert.Equal(@"d:\shares\finance\neu.docx", e.CanonicalPath);
    }

    [Theory]
    [InlineData("~WRL0001.tmp")]
    [InlineData("report.xlsx.partial")]
    [InlineData("3F2504E0-4F89-11D3-9A0C-0305E82C3301")]
    [InlineData("{3F2504E0-4F89-11D3-9A0C-0305E82C3301}.dwg")]
    public void TempRenameMuster_OriginalGeloescht_EinUpdate(string temp)
    {
        var emitted = PushAll(
            Raw(FsChangeKind.Created, temp, 0),
            Raw(FsChangeKind.Changed, temp, 50),
            Raw(FsChangeKind.Deleted, "report.xlsx", 100),
            Raw(FsChangeKind.Renamed, "report.xlsx", 150, oldName: temp));
        emitted.AddRange(FlushAfter(WindowMs * 3));

        var e = Assert.Single(emitted);
        Assert.Equal(FileAction.Update, e.Action);
        Assert.Equal(@"d:\shares\finance\report.xlsx", e.CanonicalPath);
        Assert.Equal(T0, e.Timestamp);
        Assert.Null(e.OldPath);
    }

    [Fact]
    public void TempRenameMuster_OriginalExistierteNie_Create()
    {
        var emitted = PushAll(
            Raw(FsChangeKind.Created, "~WRL0001.tmp", 0),
            Raw(FsChangeKind.Renamed, "neu.docx", 100, oldName: "~WRL0001.tmp"));
        emitted.AddRange(FlushAfter(WindowMs * 3));

        Assert.Equal(FileAction.Create, Assert.Single(emitted).Action);
    }

    [Fact]
    public void TempRenameMuster_OriginalLautDateisystemVorhanden_Update()
    {
        _existence.Existing.Add(Dir + "report.xlsx");

        var emitted = PushAll(
            Raw(FsChangeKind.Created, "x.tmp", 0),
            Raw(FsChangeKind.Renamed, "report.xlsx", 10, oldName: "x.tmp"));
        emitted.AddRange(FlushAfter(WindowMs * 3));

        Assert.Equal(FileAction.Update, Assert.Single(emitted).Action);
    }

    [Fact]
    public void RecentPaths_MerktSichBekanntePfadeOhneDateisystemzugriff()
    {
        PushAll(Raw(FsChangeKind.Created, "report.xlsx", 0));
        FlushAfter(WindowMs);
        var lookupsBefore = _existence.Lookups;

        var emitted = PushAll(
            Raw(FsChangeKind.Created, "x.tmp", 5000),
            Raw(FsChangeKind.Renamed, "report.xlsx", 5010, oldName: "x.tmp"));
        emitted.AddRange(FlushAfter(WindowMs * 10));

        Assert.Equal(FileAction.Update, Assert.Single(emitted).Action);
        Assert.Equal(lookupsBefore, _existence.Lookups);
    }

    [Fact]
    public void RecentPaths_NachLoeschenGiltPfadAlsNichtVorhanden()
    {
        PushAll(Raw(FsChangeKind.Created, "report.xlsx", 0));
        FlushAfter(WindowMs);
        PushAll(Raw(FsChangeKind.Deleted, "report.xlsx", 2000));
        FlushAfter(WindowMs * 5);

        var emitted = PushAll(
            Raw(FsChangeKind.Created, "x.tmp", 9000),
            Raw(FsChangeKind.Renamed, "report.xlsx", 9010, oldName: "x.tmp"));
        emitted.AddRange(FlushAfter(WindowMs * 20));

        Assert.Equal(FileAction.Create, Assert.Single(emitted).Action);
    }

    // ------------------------------------------------------------------ Verschieben innerhalb der Freigabe (#49)

    // FileSystemWatcher meldet ein Verschieben in einen anderen Ordner als Deleted (alt) + Created (neu).
    // Zusammengeführt wird nur mit Beweis: dieselbe Datei-ID (Volume + File-ID) vor der Löschung am alten und
    // nach der Anlage am neuen Pfad. Ohne Beweis bleiben Delete und Create erhalten (nie eine Löschung verlieren).
    private EventCoalescer MitIdentitaeten(Func<string, string, bool>? sameShare = null) => new(
        new PathNormalizer(new Dictionary<string, string>()),
        _existence,
        new CoalescerOptions { CoalesceWindowMs = WindowMs },
        _clock,
        sameShare,
        _identities);

    private List<LogicalFsEvent> Durchlauf(EventCoalescer sut, IEnumerable<(RawFsEvent Event, ulong? Id)> schritte)
    {
        var emitted = new List<LogicalFsEvent>();
        foreach (var (e, id) in schritte)
        {
            // Die Datei-ID ist am Pfad lesbar, solange das Objekt dort liegt
            if (id is { } value)
                _identities.Set(e.Path, value);
            else if (e.Kind == FsChangeKind.Deleted)
                _identities.Remove(e.Path);
            emitted.AddRange(sut.Push(e));
        }
        emitted.AddRange(sut.FlushAll());
        return emitted;
    }

    private const ulong Id1 = 0x1001;
    private const ulong Id2 = 0x2002;

    // Markierung im Fake: Objekt hat mehrere Hardlinks (Datei-ID gehört mehreren Pfaden)
    private const ulong Mehrfachlink = 1UL << 63;

    public static TheoryData<string, (RawFsEvent, ulong?)[], string, string> Verschiebungen => new()
    {
        {
            "Datei in Unterordner",
            [
                (Raw(FsChangeKind.Created, "rauchtest.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "rauchtest.txt", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\rauchtest.txt", 1005), Id1),
            ],
            @"ordner\rauchtest.txt", "rauchtest.txt"
        },
        {
            "Datei in Elternordner",
            [
                (Raw(FsChangeKind.Changed, @"ordner\a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, @"ordner\a.txt", 1000), null),
                (Raw(FsChangeKind.Created, "a.txt", 1005), Id1),
            ],
            "a.txt", @"ordner\a.txt"
        },
        {
            "Ordner verschoben",
            [
                (Raw(FsChangeKind.Created, "projekt", 0), Id1), (Raw(FsChangeKind.Deleted, "projekt", 1000), null),
                (Raw(FsChangeKind.Created, @"archiv\projekt", 1003), Id1),
            ],
            @"archiv\projekt", "projekt"
        },
        {
            "nach Umbenennen verschoben",
            [
                (Raw(FsChangeKind.Renamed, "b.txt", 0, oldName: "a.txt"), Id1), (Raw(FsChangeKind.Deleted, "b.txt", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\b.txt", 1005), Id1),
            ],
            @"ordner\b.txt", "b.txt"
        },
        {
            "verschoben und umbenannt",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "a.txt", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\b.txt", 1005), Id1),
            ],
            @"ordner\b.txt", "a.txt"
        },
        {
            "Folgeänderung am Ziel",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "a.txt", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\a.txt", 1005), Id1), (Raw(FsChangeKind.Changed, @"ordner\a.txt", 1020), Id1),
            ],
            @"ordner\a.txt", "a.txt"
        },
        {
            "am Fensterrand",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "a.txt", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\a.txt", 1000 + WindowMs - 1), Id1),
            ],
            @"ordner\a.txt", "a.txt"
        },
    };

    [Theory]
    [MemberData(nameof(Verschiebungen))]
    public void VerschiebenMitGleicherDateiId_EinMoveMitAltemPfad(
        string szenario, (RawFsEvent, ulong?)[] schritte, string ziel, string quelle)
    {
        var emitted = Durchlauf(MitIdentitaeten(), schritte);

        var e = Assert.Single(emitted, x => x.Timestamp >= T0.AddMilliseconds(1000));
        Assert.Equal(FileAction.Move, e.Action);
        Assert.Equal((Dir + ziel).ToLowerInvariant(), e.CanonicalPath);
        Assert.Equal(Dir + ziel, e.DisplayPath);
        Assert.Equal(Dir + quelle, e.OldPath);
        Assert.Equal(T0.AddMilliseconds(1000), e.Timestamp);
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    // Ohne Beweis kein Move – Löschung und Anlage bleiben einzeln erhalten
    public static TheoryData<string, (RawFsEvent, ulong?)[], FileAction[]> KeineVerschiebungen => new()
    {
        {
            "andere Datei-ID (gelöscht und gleichnamig neu angelegt)",
            [
                (Raw(FsChangeKind.Changed, "geheim.xlsx", 0), Id1), (Raw(FsChangeKind.Deleted, "geheim.xlsx", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\geheim.xlsx", 1005), Id2),
            ],
            [FileAction.Delete, FileAction.Create]
        },
        {
            "Datei-ID der Quelle unbekannt",
            [(Raw(FsChangeKind.Deleted, "a.txt", 1000), null), (Raw(FsChangeKind.Created, @"ordner\a.txt", 1005), Id1)],
            [FileAction.Delete, FileAction.Create]
        },
        {
            "Datei-ID des Ziels nicht lesbar",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "a.txt", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\a.txt", 1005), null),
            ],
            [FileAction.Delete, FileAction.Create]
        },
        {
            "Anlage nach Fensterende",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "a.txt", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\a.txt", 1000 + WindowMs), Id1),
            ],
            [FileAction.Delete, FileAction.Create]
        },
        {
            "veraltete ID: Anlage am alten Pfad nicht lesbar",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "a.txt", 100), null),
                (Raw(FsChangeKind.Created, "a.txt", 900), null), (Raw(FsChangeKind.Deleted, "a.txt", 2000), null),
                (Raw(FsChangeKind.Created, @"ordner\a.txt", 2005), Id1),
            ],
            [FileAction.Delete, FileAction.Create]
        },
        {
            "veraltete ID: alter Pfad nach Umbenennen",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Renamed, "b.txt", 1000, oldName: "a.txt"), Id1),
                (Raw(FsChangeKind.Deleted, "a.txt", 2000), null), (Raw(FsChangeKind.Created, @"ordner\a.txt", 2005), Id1),
            ],
            [FileAction.Delete, FileAction.Create]
        },
        {
            "veraltete ID: bereits von einer Löschung verbraucht",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "a.txt", 1000), null),
                (Raw(FsChangeKind.Deleted, "a.txt", 2000), null), (Raw(FsChangeKind.Created, @"ordner\a.txt", 2005), Id1),
            ],
            [FileAction.Delete, FileAction.Create]
        },
        {
            "Hardlink: Datei-ID nicht eindeutig",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1 | Mehrfachlink), (Raw(FsChangeKind.Deleted, "a.txt", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\a.txt", 1005), Id1 | Mehrfachlink),
            ],
            [FileAction.Delete, FileAction.Create]
        },
        {
            "Ziel bereits offen",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Changed, @"ordner\a.txt", 999), Id2),
                (Raw(FsChangeKind.Deleted, "a.txt", 1000), null), (Raw(FsChangeKind.Created, @"ordner\a.txt", 1005), Id1),
            ],
            [FileAction.Create, FileAction.Delete]
        },
    };

    [Theory]
    [MemberData(nameof(KeineVerschiebungen))]
    public void OhneBeweis_LoeschungUndAnlageBleibenGetrennt(
        string szenario, (RawFsEvent, ulong?)[] schritte, FileAction[] erwartet)
    {
        var emitted = Durchlauf(MitIdentitaeten(), schritte).Where(x => x.Timestamp >= T0.AddMilliseconds(999)).ToList();
        if (szenario.StartsWith("veraltete ID", StringComparison.Ordinal))
            emitted = emitted.Where(x => x.Timestamp >= T0.AddMilliseconds(2000)).ToList();

        Assert.Equal(erwartet, emitted.Select(e => e.Action));
        Assert.All(emitted, e => Assert.Null(e.OldPath));
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    [Fact]
    public void OhneIdentitaetsquelle_NieEinMove()
    {
        var emitted = PushAll(Raw(FsChangeKind.Deleted, "a.txt", 0), Raw(FsChangeKind.Created, @"ordner\a.txt", 5));
        emitted.AddRange(FlushAfter(WindowMs * 3));

        Assert.Equal([FileAction.Delete, FileAction.Create], emitted.Select(e => e.Action));
    }

    [Fact]
    public void VerschiebenZwischenFreigaben_BleibtLoeschungUndAnlage()
    {
        // Spec 3b.10: Delete/Create bleiben erhalten, den synthetischen Move liefert der MoveDetector
        var sut = MitIdentitaeten((a, b) => a.StartsWith(@"d:\shares\finance\", StringComparison.Ordinal)
                                            == b.StartsWith(@"d:\shares\finance\", StringComparison.Ordinal));

        var emitted = Durchlauf(sut,
        [
            (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "a.txt", 1000), null),
            (new RawFsEvent(@"D:\Shares\Projekte\a.txt", FsChangeKind.Created, T0.AddMilliseconds(1005)), Id1),
        ]).Where(x => x.Timestamp >= T0.AddMilliseconds(1000));

        Assert.Equal([FileAction.Delete, FileAction.Create], emitted.Select(e => e.Action));
    }

    // Eine Verschiebung bzw. Umbenennung geht nie in einer höherrangigen Folgeaktion am Ziel auf
    public static TheoryData<string, (RawFsEvent, ulong?)[], FileAction[]> FolgeaktionNachVerschieben => new()
    {
        {
            "verschoben, dann gelöscht",
            [
                (Raw(FsChangeKind.Changed, "a.txt", 0), Id1), (Raw(FsChangeKind.Deleted, "a.txt", 1000), null),
                (Raw(FsChangeKind.Created, @"ordner\a.txt", 1005), Id1), (Raw(FsChangeKind.Deleted, @"ordner\a.txt", 1100), null),
            ],
            [FileAction.Move, FileAction.Delete]
        },
        {
            "umbenannt, dann gelöscht",
            [(Raw(FsChangeKind.Renamed, "b.txt", 1000, oldName: "a.txt"), Id1), (Raw(FsChangeKind.Deleted, "b.txt", 1100), null)],
            [FileAction.Rename, FileAction.Delete]
        },
    };

    [Theory]
    [MemberData(nameof(FolgeaktionNachVerschieben))]
    public void FolgeaktionNachVerschieben_AlterPfadBleibtErhalten(
        string szenario, (RawFsEvent, ulong?)[] schritte, FileAction[] erwartet)
    {
        var emitted = Durchlauf(MitIdentitaeten(), schritte).Where(x => x.Timestamp >= T0.AddMilliseconds(1000)).ToList();

        Assert.Equal(erwartet, emitted.Select(e => e.Action));
        Assert.NotNull(emitted[0].OldPath);
        Assert.Equal(T0.AddMilliseconds(1100), emitted[1].Timestamp);
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    // ------------------------------------------------------------------ Ordner (#50)

    public static TheoryData<string, FsChangeKind[], bool, FileAction, bool> OrdnerKennzeichnung => new()
    {
        { "Änderung am Ordner", [FsChangeKind.Changed], true, FileAction.Update, true },
        { "Änderung an Datei", [FsChangeKind.Changed], false, FileAction.Update, false },
        { "Ordner angelegt und geändert", [FsChangeKind.Created, FsChangeKind.Changed], true, FileAction.Create, true },
        { "Ordner angelegt", [FsChangeKind.Created], true, FileAction.Create, true },
        { "Datei angelegt", [FsChangeKind.Created], false, FileAction.Create, false },
    };

    [Theory]
    [MemberData(nameof(OrdnerKennzeichnung))]
    public void AenderungAmOrdner_WirdAlsOrdnerGekennzeichnet(
        string szenario, FsChangeKind[] kinds, bool istOrdner, FileAction aktion, bool erwartet)
    {
        if (istOrdner)
            _existence.Directories.Add(Dir + "projekt");

        PushAll(kinds.Select((k, i) => Raw(k, "projekt", i * 10)).ToArray());

        var e = Assert.Single(FlushAfter(WindowMs));
        Assert.Equal(aktion, e.Action);
        Assert.Equal(erwartet, e.IsDirectory);
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    // ------------------------------------------------------------------ Ausschlüsse

    [Theory]
    [InlineData("~$report.docx")]
    [InlineData("liegen_geblieben.tmp")]
    public void AusgeschlosseneDateien_WerdenNachCoalescingVerworfen(string name)
    {
        PushAll(Raw(FsChangeKind.Created, name, 0), Raw(FsChangeKind.Changed, name, 10));

        Assert.Empty(FlushAfter(WindowMs));
    }

    [Fact]
    public void UmbenennenAufAusgeschlossenenNamen_WirdNichtVerworfen()
    {
        PushAll(Raw(FsChangeKind.Renamed, "versteckt.tmp", 0, oldName: "geheim.xlsx"));

        var e = Assert.Single(FlushAfter(WindowMs));
        Assert.Equal(FileAction.Rename, e.Action);
        Assert.Equal(Dir + "geheim.xlsx", e.OldPath);
    }

    [Fact]
    public void TempDateiNichtBeobachtetAngelegt_KeinSpeichermuster_SondernRename()
    {
        PushAll(Raw(FsChangeKind.Renamed, "report.xlsx", 0, oldName: "alt.tmp"));

        var e = Assert.Single(FlushAfter(WindowMs));
        Assert.Equal(FileAction.Rename, e.Action);
        Assert.Equal(Dir + "alt.tmp", e.OldPath);
    }

    // ------------------------------------------------------------------ Flush beim Herunterfahren (#41)

    public static TheoryData<string, RawFsEvent[], FileAction[]> FlushAllFaelle => new()
    {
        { "ein offenes Fenster", [Raw(FsChangeKind.Changed, "a.txt", 0)], [FileAction.Update] },
        {
            "zwei Pfade, nach Zeit sortiert",
            [Raw(FsChangeKind.Created, "b.txt", 10), Raw(FsChangeKind.Deleted, "a.txt", 20)],
            [FileAction.Create, FileAction.Delete]
        },
        {
            "zusammengefasst zur höchsten Absicht",
            [Raw(FsChangeKind.Created, "a.txt", 0), Raw(FsChangeKind.Changed, "a.txt", 5)],
            [FileAction.Create]
        },
        { "ausgeschlossenes Eigenrauschen", [Raw(FsChangeKind.Created, "~$report.xlsx", 0)], [] },
        { "nichts offen", [], [] },
    };

    [Theory]
    [MemberData(nameof(FlushAllFaelle))]
    public void FlushAll_SchliesstAlleOffenenFensterSofort_GenauEinmal(
        string szenario, RawFsEvent[] events, FileAction[] erwartet)
    {
        Assert.Empty(PushAll(events));
        Assert.Equal(events.Select(e => e.Path.ToLowerInvariant()).Distinct().Count(), _sut.PendingCount);

        // Ohne Uhrvorlauf: das Fenster ist noch nicht abgelaufen
        var flushed = _sut.FlushAll().ToList();

        Assert.Equal(erwartet, flushed.Select(e => e.Action));
        Assert.Equal(0, _sut.PendingCount);
        Assert.Empty(_sut.FlushAll());
        Assert.Empty(FlushAfter(WindowMs));
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    private sealed class FakeExistence : IPathExistence
    {
        public HashSet<string> Existing { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Directories { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int Lookups { get; private set; }

        public bool IsDirectory(string path) => Directories.Contains(path);

        public bool Exists(string path)
        {
            Lookups++;
            return Existing.Contains(path);
        }
    }

    private sealed class FakeIdentities : IFileIdentityProvider
    {
        private readonly Dictionary<string, ulong> _ids = new(StringComparer.OrdinalIgnoreCase);

        public void Set(string path, ulong id) => _ids[path] = id;

        public void Remove(string path) => _ids.Remove(path);

        public bool TryGetIdentity(string path, out FileIdentity identity)
        {
            identity = default;
            if (!_ids.TryGetValue(path, out var id))
                return false;
            identity = new FileIdentity(0xABCD, id & ~Mehrfachlink, (id & Mehrfachlink) != 0 ? 2u : 1u);
            return true;
        }
    }
}

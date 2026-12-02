using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Ordner-Ereignisse in der Korrelation (#50): Anlagen werden über den Zugriff am Elternordner (AddFile/AddSubdirectory)
/// zugeordnet, reine Änderungszeit-Meldungen auf Ordnern ohne Attribut-/ACL-Nachweis werden verworfen.
/// </summary>
public class CorrelatorFolderTests
{
    private const int WindowMs = 2000;
    private const int GraceMs = 8000;
    private const string Parent = @"D:\Shares\Finance\Projekte";
    private const string Folder = Parent + @"\Neu";
    private const string File = Parent + @"\plan.dwg";

    private const uint AddFile = 0x2;
    private const uint AddSubdirectory = 0x4;
    private const uint WriteEa = 0x10;
    private const uint WriteAttributes = 0x100;
    private const uint Delete = 0x10000;
    private const uint WriteDac = 0x40000;

    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly Correlator _sut;
    private long _recordId;

    public CorrelatorFolderTests()
    {
        var normalizer = new PathNormalizer(new Dictionary<string, string>());
        _sut = new Correlator(normalizer, new ActionDecoder(), new CorrelatorOptions(WindowMs, GraceMs), _clock);
    }

    private static LogicalFsEvent Fs(FileAction action, string path, int ms = 0, bool directory = false, string? oldPath = null) =>
        new(path.ToLowerInvariant(), path, action, T0.AddMilliseconds(ms), oldPath, IsDirectory: directory);

    private SecurityAuditEvent Sec(string path, uint mask, SubjectIdentity? who = null, int ms = 0, int eventId = 4663) =>
        new(eventId, path, mask, who ?? Alice, T0.AddMilliseconds(ms), ++_recordId);

    private List<CorrelatedEvent> DrainAfterGrace()
    {
        var result = new List<CorrelatedEvent>();
        _clock.Advance(TimeSpan.FromMilliseconds(WindowMs));
        result.AddRange(_sut.Drain());
        _clock.Advance(TimeSpan.FromMilliseconds(GraceMs));
        result.AddRange(_sut.Drain());
        return result;
    }

    // ------------------------------------------------------------------ Anlage über den Elternordner

    public static TheoryData<string, LogicalFsEvent, uint, int, AttributionState> AnlagenUeberElternordner => new()
    {
        { "Ordner, AddSubdirectory", Fs(FileAction.Create, Folder, directory: true), AddSubdirectory, 100, AttributionState.Inferred },
        { "Ordner, Zugriff vor der Meldung", Fs(FileAction.Create, Folder, ms: 500, directory: true), AddSubdirectory, 0, AttributionState.Inferred },
        { "Datei ohne eigenes Ereignis, AddFile", Fs(FileAction.Create, File), AddFile, 100, AttributionState.Inferred },
        { "nur DELETE am Elternordner", Fs(FileAction.Create, Folder, directory: true), Delete, 100, AttributionState.NoSubject },
        { "Zugriff außerhalb des Fensters", Fs(FileAction.Create, Folder, directory: true), AddSubdirectory, WindowMs + 1, AttributionState.NoSubject },
        { "Datei-Update nutzt Elternzugriff nicht", Fs(FileAction.Update, File), AddFile, 100, AttributionState.NoSubject },
    };

    [Theory]
    [MemberData(nameof(AnlagenUeberElternordner))]
    public void Anlage_WirdUeberZugriffAmElternordnerZugeordnet(
        string szenario, LogicalFsEvent fs, uint mask, int ms, AttributionState erwartet)
    {
        _sut.AddFsEvent(fs);
        _sut.AddSecurityEvent(Sec(Parent, mask, ms: ms));

        var e = Assert.Single(DrainAfterGrace(), x => x.CanonicalPath == fs.CanonicalPath);
        Assert.Equal(erwartet, e.AttributionState);
        Assert.Equal(fs.Action, e.Action);
        if (erwartet == AttributionState.Inferred)
        {
            Assert.Equal(Alice, e.Subject);
            Assert.InRange(e.CorrelationConfidence, 0.01, 0.99);
        }
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    [Fact]
    public void ZweiOrdnerImSelbenElternordner_JederVerbrauchtEinenZugriff()
    {
        _sut.AddFsEvent(Fs(FileAction.Create, Parent + @"\a", ms: 0, directory: true));
        _sut.AddFsEvent(Fs(FileAction.Create, Parent + @"\b", ms: 10, directory: true));
        _sut.AddSecurityEvent(Sec(Parent, AddSubdirectory, ms: 0));
        _sut.AddSecurityEvent(Sec(Parent, AddSubdirectory, Bob, ms: 10));

        var events = DrainAfterGrace();

        Assert.Equal(2, events.Count);
        Assert.All(events, e => Assert.NotEqual(AttributionState.NoSubject, e.AttributionState));
        Assert.Equal(Alice, events[0].Subject);
        Assert.DoesNotContain(events, e => e.AttributionState == AttributionState.NoFsEvent);
    }

    [Fact]
    public void OrdnerUndUnterordnerAngelegt_ZugriffAmOrdnerGehoertZumUnterordner()
    {
        // mkdir Neu\Sub: AddSubdirectory am Elternordner (für Neu) und an Neu (für Sub)
        const string sub = Folder + @"\Sub";
        _sut.AddFsEvent(Fs(FileAction.Create, Folder, ms: 0, directory: true));
        _sut.AddFsEvent(Fs(FileAction.Create, sub, ms: 1, directory: true));
        _sut.AddSecurityEvent(Sec(Parent, AddSubdirectory, ms: 0));
        _sut.AddSecurityEvent(Sec(Folder, AddSubdirectory, ms: 1));

        var events = DrainAfterGrace();

        Assert.Equal([Folder, sub], events.Select(e => e.DisplayPath));
        Assert.All(events, e => Assert.Equal(AttributionState.Inferred, e.AttributionState));
        Assert.All(events, e => Assert.Equal(Alice, e.Subject));
    }

    [Fact]
    public void VerschiedeneBenutzerAmElternordner_Ambiguous_FruehesterGewinnt()
    {
        _sut.AddFsEvent(Fs(FileAction.Create, Folder, directory: true));
        _sut.AddSecurityEvent(Sec(Parent, AddSubdirectory, ms: 0));
        _sut.AddSecurityEvent(Sec(Parent, AddSubdirectory, Bob, ms: 100));

        var e = Assert.Single(DrainAfterGrace(), x => x.DisplayPath == Folder);
        Assert.Equal(AttributionState.Ambiguous, e.AttributionState);
        Assert.Equal(Alice, e.Subject);
        Assert.Equal(2, e.AmbiguousCandidates.Count);
    }

    // Eigenes Ereignis vorhanden: der Zugriff am Elternordner gehört zur selben Operation und wird mitverbraucht,
    // statt als NoFsEvent-„Update“ am Ordner aufzutauchen
    public static TheoryData<string, LogicalFsEvent, SecurityAuditEvent, string> MitverbrauchteElternzugriffe => new()
    {
        { "Datei angelegt", Fs(FileAction.Create, File), new(4663, File, AddFile, Alice, T0, 900), Parent },
        {
            "Datei verschoben",
            Fs(FileAction.Move, Parent + @"\ordner\plan.dwg", oldPath: File),
            new(4663, File, Delete, Alice, T0, 900),
            Parent + @"\ordner"
        },
        {
            "Datei umbenannt",
            Fs(FileAction.Rename, Parent + @"\neu.dwg", oldPath: File),
            new(4663, File, Delete, Alice, T0, 900),
            Parent
        },
    };

    [Theory]
    [MemberData(nameof(MitverbrauchteElternzugriffe))]
    public void EigenesEreignis_ElternzugriffDesselbenBenutzersWirdMitverbraucht(
        string szenario, LogicalFsEvent fs, SecurityAuditEvent eigenes, string elternordner)
    {
        _sut.AddFsEvent(fs);
        _sut.AddSecurityEvent(eigenes);
        _sut.AddSecurityEvent(new SecurityAuditEvent(4663, elternordner, AddFile, Alice, T0, 901));

        var e = Assert.Single(DrainAfterGrace());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(fs.Action, e.Action);
        Assert.Equal([900L, 901L], e.SourceRecords!.Select(r => r.RecordId));
        Assert.Equal(0, _sut.PendingCount);
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    [Fact]
    public void ZweiBenutzerAmElternordner_ZweiterOrdnerInferredMitSeinemBenutzer()
    {
        _sut.AddFsEvent(Fs(FileAction.Create, Parent + @"\a", ms: 0, directory: true));
        _sut.AddFsEvent(Fs(FileAction.Create, Parent + @"\b", ms: 10, directory: true));
        _sut.AddSecurityEvent(Sec(Parent, AddSubdirectory, ms: 0));
        _sut.AddSecurityEvent(Sec(Parent, AddSubdirectory, Bob, ms: 10));

        var events = DrainAfterGrace();

        Assert.Equal([AttributionState.Ambiguous, AttributionState.Inferred], events.Select(e => e.AttributionState));
        Assert.Equal(Bob, events[1].Subject);
    }

    // Ein Elternzugriff wird nur mitverbraucht, wenn keine andere offene Anlage im selben Ordner ihn braucht
    public static TheoryData<string, LogicalFsEvent, int> GeschwisterBrauchenElternzugriff => new()
    {
        { "Ordner nach der Datei", Fs(FileAction.Create, Folder, ms: 10, directory: true), 10 },
        { "Ordner vor der Datei gemeldet", Fs(FileAction.Create, Folder, ms: 0, directory: true), 5 },
        { "verschobener Ordner", Fs(FileAction.Move, Folder, ms: 10, directory: true, oldPath: @"D:\Shares\Alt\Neu"), 10 },
    };

    [Theory]
    [MemberData(nameof(GeschwisterBrauchenElternzugriff))]
    public void EigenesEreignis_VerbrauchtKeinenElternzugriffDenEinGeschwisterBraucht(
        string szenario, LogicalFsEvent geschwister, int zugriffMs)
    {
        _sut.AddFsEvent(Fs(FileAction.Create, File, ms: 5));
        _sut.AddSecurityEvent(Sec(File, AddFile, ms: 5));
        _sut.AddFsEvent(geschwister);
        _sut.AddSecurityEvent(Sec(Parent, AddSubdirectory, ms: zugriffMs));

        var events = DrainAfterGrace();

        var datei = Assert.Single(events, e => e.DisplayPath == File);
        Assert.Equal(AttributionState.Matched, datei.AttributionState);
        var ordner = Assert.Single(events, e => e.DisplayPath == Folder);
        Assert.Equal(AttributionState.Inferred, ordner.AttributionState);
        Assert.Equal(Alice, ordner.Subject);
        Assert.Equal(2, events.Count);
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    [Fact]
    public void ElternzugriffEinesAnderenBenutzers_WirdNichtMitverbraucht()
    {
        _sut.AddFsEvent(Fs(FileAction.Create, File));
        _sut.AddSecurityEvent(Sec(File, AddFile));
        _sut.AddSecurityEvent(Sec(Parent, AddFile, Bob));

        var events = DrainAfterGrace();

        Assert.Equal(2, events.Count);
        Assert.Contains(events, e => e.AttributionState == AttributionState.Matched && e.Subject == Alice);
        Assert.Contains(events, e => e.AttributionState == AttributionState.NoFsEvent && e.Subject == Bob);
    }

    // ------------------------------------------------------------------ Änderungen an Ordnern

    public static TheoryData<string, uint, int, FileAction> OrdnerAenderungenMitNachweis => new()
    {
        { "Attribute", WriteAttributes, 4663, FileAction.Update },
        { "erweiterte Attribute", WriteEa, 4663, FileAction.Update },
        { "DACL per 4663", WriteDac, 4663, FileAction.PermissionChange },
        { "Berechtigungsänderung 4670", 0, 4670, FileAction.PermissionChange },
    };

    [Theory]
    [MemberData(nameof(OrdnerAenderungenMitNachweis))]
    public void OrdnerAenderungMitAttributOderAclNachweis_BleibtErhalten(
        string szenario, uint mask, int eventId, FileAction erwartet)
    {
        _sut.AddFsEvent(Fs(FileAction.Update, Folder, directory: true));
        _sut.AddSecurityEvent(Sec(Folder, mask, eventId: eventId));

        var e = Assert.Single(DrainAfterGrace());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(erwartet, e.Action);
        Assert.Equal(Alice, e.Subject);
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    [Fact]
    public void OrdnerAenderungOhneNachweis_WirdVerworfen()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, Folder, directory: true));

        Assert.Empty(DrainAfterGrace());
        Assert.Equal(0, _sut.PendingCount);
        Assert.Equal(1, _sut.DroppedDirectoryTimestampUpdates);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OrdnerAenderungOhneNachweis_InSecurityLogLuecke_BleibtNoSubjectMitLueckenhinweis(bool herunterfahren)
    {
        // Ohne bestätigte Abdeckung fehlt der Nachweis womöglich nur wegen der Lücke: nie verwerfen (fail closed)
        _sut.MarkSecurityGap(T0.AddSeconds(-1), T0.AddSeconds(1));
        _sut.AddFsEvent(Fs(FileAction.Update, Folder, directory: true));

        var e = Assert.Single(herunterfahren ? _sut.FlushAll() : DrainAfterGrace());
        Assert.Equal(AttributionState.NoSubject, e.AttributionState);
        Assert.True(e.SecurityGap);
        Assert.Equal(0, _sut.DroppedDirectoryTimestampUpdates);
    }

    [Fact]
    public void OrdnerAenderungOhneNachweis_AuchBeimHerunterfahrenVerworfen()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, Folder, directory: true));

        Assert.Empty(_sut.FlushAll());
        Assert.Equal(0, _sut.PendingCount);
    }

    [Fact]
    public void OrdnerAenderungDurchKindoperation_ZugriffBleibtAlsNoFsEventErhalten()
    {
        // Ohne FSW-Meldung des Kindes beweist der Zugriff am Ordner trotzdem eine Anlage darin (kein stiller Verlust)
        _sut.AddFsEvent(Fs(FileAction.Update, Folder, directory: true));
        _sut.AddSecurityEvent(Sec(Folder, AddFile));

        var e = Assert.Single(DrainAfterGrace());
        Assert.Equal(AttributionState.NoFsEvent, e.AttributionState);
        Assert.Equal(Alice, e.Subject);
    }

    [Fact]
    public void DateiAenderung_PaartWieBisherMitSchreibzugriff()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, File));
        _sut.AddSecurityEvent(Sec(File, AddFile));

        var e = Assert.Single(DrainAfterGrace());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(FileAction.Update, e.Action);
    }
}

using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Ordner-Anlage über das Auflisten (#57, Option C): Die Freigaben-SACL überwacht zusätzlich ListDirectory auf Ordnern
/// (nur ContainerInherit). <c>mkdir</c> erzeugt damit ein 4656 mit Lesemaske am neuen Ordner; es belegt den Benutzer der
/// Anlage. Ungepaarte Lese-Ereignisse auf Ordnern (jedes Durchsuchen) werden verworfen, ohne die Lese-Überwachung von
/// Dateien (<c>EnableReadAuditing</c>) zu brechen.
/// </summary>
public class CorrelatorFolderReadTests
{
    private const int WindowMs = 2000;
    private const int GraceMs = 8000;
    private const string Parent = @"D:\Shares\Finance\Projekte";
    private const string Folder = Parent + @"\Neu";
    private const string File = Parent + @"\plan.dwg";

    // Gemessen auf util01: Synchronize | ReadAttributes | ListDirectory
    private const uint MkdirOpen = 0x100081;
    private const uint FileRead = 0x120089;

    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly HashSet<string> _directories = new(StringComparer.OrdinalIgnoreCase) { Parent, Folder };
    private long _recordId;

    private Correlator Create(bool readAuditing = true, bool mitRichtlinie = true) => new(
        new PathNormalizer(new Dictionary<string, string>()), new ActionDecoder(), new CorrelatorOptions(WindowMs, GraceMs), _clock,
        mitRichtlinie ? new UnpairedReadPolicy(_ => readAuditing, _directories.Contains) : null);

    private static LogicalFsEvent Fs(FileAction action, string path, int ms = 0, bool directory = false, bool recovered = false) =>
        new(path.ToLowerInvariant(), path, action, T0.AddMilliseconds(ms), Recovered: recovered, IsDirectory: directory);

    private SecurityAuditEvent Sec(string path, uint mask, SubjectIdentity? who = null, int ms = 0, int eventId = 4656) =>
        new(eventId, path, mask, who ?? Alice, T0.AddMilliseconds(ms), ++_recordId);

    private List<CorrelatedEvent> DrainAfterGrace(Correlator sut)
    {
        var result = new List<CorrelatedEvent>();
        _clock.Advance(TimeSpan.FromMilliseconds(WindowMs));
        result.AddRange(sut.Drain());
        _clock.Advance(TimeSpan.FromMilliseconds(GraceMs));
        result.AddRange(sut.Drain());
        return result;
    }

    [Theory]
    [InlineData(4656)]
    [InlineData(4663)]
    public void OrdnerAnlage_MitLesezugriffAmNeuenOrdner_IstMatched(int eventId)
    {
        var sut = Create(readAuditing: false);
        sut.AddFsEvent(Fs(FileAction.Create, Folder, directory: true));
        sut.AddSecurityEvent(Sec(Folder, MkdirOpen, ms: 5, eventId: eventId));

        var e = Assert.Single(DrainAfterGrace(sut));
        Assert.Equal((FileAction.Create, AttributionState.Matched), (e.Action, e.AttributionState));
        Assert.Equal(Alice, e.Subject);
        Assert.Equal(0, sut.PendingCount);
    }

    [Fact]
    public void OrdnerAnlage_FolgendesAuflistenDesselbenBenutzers_WirdMitverbraucht()
    {
        // Explorer öffnet den neuen Ordner gleich danach erneut: eine Zeile, kein zusätzliches Lese-Ereignis
        var sut = Create();
        sut.AddFsEvent(Fs(FileAction.Create, Folder, directory: true));
        sut.AddSecurityEvent(Sec(Folder, MkdirOpen, ms: 5));
        sut.AddSecurityEvent(Sec(Folder, MkdirOpen, ms: 300, eventId: 4663));

        var e = Assert.Single(DrainAfterGrace(sut));
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(2, e.SourceRecords!.Count);
    }

    [Fact]
    public void DateiAnlage_WirdNichtUeberLesezugriffZugeordnet()
    {
        // Nur Ordner: Bei Dateien belegt ein reines Lesen keine Anlage
        var sut = Create(readAuditing: false);
        sut.AddFsEvent(Fs(FileAction.Create, File));
        sut.AddSecurityEvent(Sec(File, FileRead, ms: 5));

        var e = Assert.Single(DrainAfterGrace(sut));
        Assert.Equal((FileAction.Create, AttributionState.NoSubject), (e.Action, e.AttributionState));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void UngepaartesLesenAufOrdnern_WirdVerworfen(bool readAuditing)
    {
        var sut = Create(readAuditing);
        sut.AddSecurityEvent(Sec(Parent, MkdirOpen, who: Bob));
        sut.AddSecurityEvent(Sec(Parent, MkdirOpen, who: Bob, ms: 1, eventId: 4663));

        Assert.Empty(DrainAfterGrace(sut));
        Assert.Equal(0, sut.PendingCount);
        Assert.Equal(2, sut.DroppedUnpairedReads);
    }

    [Fact]
    public void UngepaartesLesenAufDateien_MitLeseUeberwachung_BleibtErhalten()
    {
        var sut = Create(readAuditing: true);
        sut.AddSecurityEvent(Sec(File, FileRead, eventId: 4663));

        var e = Assert.Single(DrainAfterGrace(sut));
        Assert.Equal((FileAction.Read, AttributionState.NoFsEvent), (e.Action, e.AttributionState));
        Assert.Equal(0, sut.DroppedUnpairedReads);
    }

    [Fact]
    public void UngepaartesLesenAufDateien_OhneLeseUeberwachung_WirdVerworfen()
    {
        var sut = Create(readAuditing: false);
        sut.AddSecurityEvent(Sec(File, FileRead, eventId: 4663));

        Assert.Empty(DrainAfterGrace(sut));
        Assert.Equal(1, sut.DroppedUnpairedReads);
    }

    [Fact]
    public void Herunterfahren_VerwirftUngepaartesLesenAufOrdnernEbenfalls()
    {
        var sut = Create();
        sut.AddSecurityEvent(Sec(Parent, MkdirOpen, who: Bob));

        Assert.Empty(sut.FlushAll());
    }

    [Fact]
    public void OhneRichtlinie_BleibtUngepaartesLesenErhalten()
    {
        // Standard (z. B. ohne Freigabenkonfiguration): bisheriges Verhalten
        var sut = Create(mitRichtlinie: false);
        sut.AddSecurityEvent(Sec(Parent, MkdirOpen, who: Bob));

        var e = Assert.Single(DrainAfterGrace(sut));
        Assert.Equal(FileAction.Read, e.Action);
    }

    [Fact]
    public void SchreibenAufOrdnern_WirdNichtVerworfen()
    {
        // Nur reine Lese-Ereignisse fallen weg; ein Löschen ohne FSW-Meldung bleibt sichtbar
        var sut = Create();
        sut.AddSecurityEvent(Sec(Folder, 0x10000, who: Bob, eventId: 4663));

        var e = Assert.Single(DrainAfterGrace(sut));
        Assert.Equal((FileAction.Delete, AttributionState.NoFsEvent), (e.Action, e.AttributionState));
    }

    // ------------------------------------------------------------------ Sicherheitsprüfung (TOCTOU, Fehlzuordnung)

    [Fact]
    public void Ordnereigenschaft_WirdBeimEingangBestimmt_nichtBeimVerwerfen()
    {
        // Datei gelesen, danach durch einen gleichnamigen Ordner ersetzt: das Lesen bleibt erhalten
        var sut = Create(readAuditing: true);
        sut.AddSecurityEvent(Sec(File, FileRead, who: Bob, eventId: 4663));
        _directories.Add(File);

        var e = Assert.Single(DrainAfterGrace(sut));
        Assert.Equal(FileAction.Read, e.Action);
    }

    [Theory]
    [InlineData(FileAction.Delete)]
    [InlineData(FileAction.Create)]
    public void LesenAmOrdner_BeiAenderungDesPfads_BleibtErhalten(FileAction aenderung)
    {
        // Pfad wurde im Zeitraum ersetzt: Ordner-Eigenschaft unsicher, Lesen nicht verwerfen
        _directories.Add(File);
        var sut = Create(readAuditing: true);
        sut.AddSecurityEvent(Sec(File, FileRead, who: Bob, eventId: 4663));
        sut.AddFsEvent(Fs(aenderung, File, ms: 50));

        Assert.Contains(DrainAfterGrace(sut), x => x.Action == FileAction.Read);
    }

    [Fact]
    public void NachgetrageneOrdnerAnlage_WirdNichtUeberLesezugriffZugeordnet()
    {
        // Abgleich/Rescan: Zeitstempel ist die Änderungszeit des Ordners, kein Beleg der Anlage
        var sut = Create(readAuditing: false);
        sut.AddFsEvent(Fs(FileAction.Create, Folder, directory: true, recovered: true));
        sut.AddSecurityEvent(Sec(Folder, MkdirOpen, who: Bob, ms: 5));

        var e = Assert.Single(DrainAfterGrace(sut));
        Assert.Equal((FileAction.Create, AttributionState.NoSubject), (e.Action, e.AttributionState));
    }

    [Theory]
    [InlineData(0x120089u)]   // READ_CONTROL | SYNCHRONIZE | ReadEa | ReadAttributes | ReadData: typisches Dateilesen
    [InlineData(0x120081u)]   // mit READ_CONTROL: kein reines Auflisten
    public void LesenAmOrdner_MitMaskeJenseitsDesAuflistens_BleibtBeiLeseUeberwachungErhalten(uint maske)
    {
        // Verworfen wird nur eine reine Ordner-Öffnung (ListDirectory, Traverse, ReadEa/ReadAttributes, SYNCHRONIZE)
        var sut = Create(readAuditing: true);
        sut.AddSecurityEvent(Sec(Parent, maske, who: Bob, eventId: 4663));

        Assert.Contains(DrainAfterGrace(sut), x => x.Action == FileAction.Read);
    }
}

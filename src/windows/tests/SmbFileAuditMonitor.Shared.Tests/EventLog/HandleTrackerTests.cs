using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;

namespace SmbFileAuditMonitor.Shared.Tests.EventLog;

/// <summary>
/// Tabellentests für den Handle-Tracker (#39): 4660 enthält keinen Pfad und wird über
/// HandleId + ProcessId + Prozessname + Subjekt-SID mit dem vorausgehenden 4656/4663 verknüpft.
/// </summary>
public class HandleTrackerTests
{
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");
    private const string Explorer = @"C:\Windows\explorer.exe";
    private const string PfadA = @"C:\Shares\folderwatcher\Projekte\A.dwg";
    private const string PfadB = @"C:\Shares\folderwatcher\Projekte\B.dwg";

    private static readonly TimeSpan Lebensdauer = TimeSpan.FromMinutes(5);

    private const ulong ExplorerPid = 0x1a2c;

    /// <summary>Ereigniszeit der nächsten erzeugten Events (Ablauf wird gegen Ereigniszeit gemessen, nicht Uhrzeit).</summary>
    private DateTime _ereigniszeit = new(2026, 10, 19, 12, 0, 0, DateTimeKind.Utc);
    private long _recordId = 1000;

    private static HandleTracker NeuerTracker(int kapazitaet = 100) =>
        new(new HandleTrackerOptions(Lebensdauer, kapazitaet));

    private FileAccessParsed Open(int eventId, string handle, string pfad,
        SubjectIdentity? subjekt = null, string? prozess = Explorer, ulong? pid = ExplorerPid) =>
        new(new SecurityAuditEvent(eventId, pfad, (uint)AccessMaskFlags.Delete, subjekt ?? Alice, _ereigniszeit),
            ++_recordId, handle, "File", prozess, ProcessId: pid);

    private FileAccessParsed Delete(string handle, SubjectIdentity? subjekt = null, string? prozess = Explorer,
        ulong? pid = ExplorerPid) =>
        new(new SecurityAuditEvent(4660, string.Empty, (uint)AccessMaskFlags.Delete, subjekt ?? Alice, _ereigniszeit),
            ++_recordId, handle, null, prozess, ProcessId: pid);

    // ---------- Zuordnung 4656/4663 → 4660 ----------

    [Theory]
    [InlineData(4656)]
    [InlineData(4663)]
    public void Track_OeffnenDannLoeschen_LiefertDeleteMitPfadUndSubjekt(int eventId)
    {
        var tracker = NeuerTracker();

        var offen = tracker.Track(Open(eventId, "0x4ac", PfadA));
        var geloescht = Delete("0x4ac");
        var r = Assert.IsType<HandleDeleteResolved>(tracker.Track(geloescht));

        Assert.IsType<HandlePassedThrough>(offen);
        Assert.Equal(4660, r.Parsed.Event.EventId);
        Assert.Equal(PfadA, r.Parsed.Event.ObjectName);
        Assert.Equal(Alice, r.Parsed.Event.Subject);
        Assert.Equal((uint)AccessMaskFlags.Delete, r.Parsed.Event.AccessMask);
        Assert.Equal(geloescht.Event.Timestamp, r.Parsed.Event.Timestamp);
        Assert.Equal(geloescht.RecordId, r.Parsed.RecordId);
        Assert.Equal("File", r.Parsed.ObjectType);
        Assert.Equal(0, tracker.UnresolvedCount);
    }

    [Fact]
    public void Track_OeffnenUndZugriffAufVerschiedeneHandles_OrdnetJeweilsRichtigZu()
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x10", PfadA));
        tracker.Track(Open(4663, "0x20", PfadB));

        var b = Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x20")));
        var a = Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x10")));

        Assert.Equal(PfadB, b.Parsed.Event.ObjectName);
        Assert.Equal(PfadA, a.Parsed.Event.ObjectName);
    }

    [Fact]
    public void Track_HandleIdGrossKleinschreibung_WirdIgnoriert()
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4AC", PfadA));

        Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x4ac")));
    }

    [Fact]
    public void Track_4670_WirdDurchgereichtUndMerktPfad()
    {
        var tracker = NeuerTracker();

        Assert.IsType<HandlePassedThrough>(tracker.Track(Open(4670, "0x4ac", PfadA)));
        Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x4ac")));
    }

    // ---------- Kein Fehlzuordnen ----------

    public static TheoryData<string, string, SubjectIdentity, string?> AbweichenderSchluessel => new()
    {
        { "andere HandleId", "0x999", Alice, Explorer },
        { "anderes Subjekt", "0x4ac", Bob, Explorer },
        { "anderer Prozess", "0x4ac", Alice, @"C:\Windows\System32\cmd.exe" },
        { "Prozess fehlt", "0x4ac", Alice, null },
    };

    [Theory]
    [MemberData(nameof(AbweichenderSchluessel))]
    public void Track_AbweichenderSchluessel_LiefertUnresolved(string fall, string handle, SubjectIdentity subjekt, string? prozess)
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4ac", PfadA));

        var r = Assert.IsType<HandleDeleteUnresolved>(tracker.Track(Delete(handle, subjekt, prozess)));

        Assert.True(r.Parsed.Event.ObjectName.Length == 0, fall);
        Assert.Equal(1, tracker.UnresolvedCount);
    }

    [Fact]
    public void Track_GleicherProzessnameAndereProcessId_KeineFehlzuordnung()
    {
        // Zwei explorer.exe desselben Benutzers können dieselbe HandleId vergeben.
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4ac", PfadA, pid: 0x100));
        tracker.Track(Open(4656, "0x4ac", PfadB, pid: 0x200));

        var a = Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x4ac", pid: 0x100)));
        var b = Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x4ac", pid: 0x200)));
        Assert.IsType<HandleDeleteUnresolved>(tracker.Track(Delete("0x4ac", pid: 0x300)));

        Assert.Equal(PfadA, a.Parsed.Event.ObjectName);
        Assert.Equal(PfadB, b.Parsed.Event.ObjectName);
        Assert.Equal(1, tracker.UnresolvedCount);
    }

    [Fact]
    public void Track_ProcessIdFehltNur4660_LiefertUnresolved()
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4ac", PfadA));

        Assert.IsType<HandleDeleteUnresolved>(tracker.Track(Delete("0x4ac", pid: null)));
    }

    [Fact]
    public void Track_ZweitesLoeschenAufGleichemHandle_LiefertUnresolved()
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4ac", PfadA));
        Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x4ac")));

        Assert.IsType<HandleDeleteUnresolved>(tracker.Track(Delete("0x4ac")));
        Assert.Equal(1, tracker.UnresolvedCount);
    }

    [Fact]
    public void Track_NachClose_LiefertUnresolved()
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4ac", PfadA));

        tracker.Close("0x4ac", ExplorerPid, Explorer, Alice.Sid);

        Assert.IsType<HandleDeleteUnresolved>(tracker.Track(Delete("0x4ac")));
    }

    [Fact]
    public void Track_WiederverwendetesHandleNachClose_OrdnetNeuenPfadZu()
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4ac", PfadA));
        tracker.Close("0x4ac", ExplorerPid, Explorer, Alice.Sid);
        tracker.Track(Open(4656, "0x4ac", PfadB));

        var r = Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x4ac")));

        Assert.Equal(PfadB, r.Parsed.Event.ObjectName);
    }

    [Fact]
    public void Track_WiederverwendetesHandleOhneClose_Neues4656UeberschreibtPfad()
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4ac", PfadA));
        tracker.Track(Open(4656, "0x4ac", PfadB));

        var r = Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x4ac")));

        Assert.Equal(PfadB, r.Parsed.Event.ObjectName);
    }

    // ---------- Speichergrenzen ----------

    [Fact]
    public void Track_NachAblaufDerLebensdauer_LiefertUnresolved()
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4ac", PfadA));

        _ereigniszeit += Lebensdauer + TimeSpan.FromSeconds(1);

        var r = Assert.IsType<HandleDeleteUnresolved>(tracker.Track(Delete("0x4ac")));
        Assert.Contains("abgelaufen", r.Reason);
        Assert.Equal(1, tracker.UnresolvedCount);
    }

    [Fact]
    public void Track_InnerhalbDerLebensdauer_LiefertResolved()
    {
        var tracker = NeuerTracker();
        tracker.Track(Open(4656, "0x4ac", PfadA));

        _ereigniszeit += Lebensdauer;

        Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x4ac")));
    }

    [Fact]
    public void Track_NachgelesenesLogMitAlterEreigniszeit_LaeuftNichtAb()
    {
        // Rückstau: Events werden lange nach ihrer Entstehung gelesen; maßgeblich ist der Abstand der Ereigniszeiten.
        var tracker = NeuerTracker();
        _ereigniszeit = new DateTime(2026, 10, 1, 8, 0, 0, DateTimeKind.Utc);
        tracker.Track(Open(4656, "0x4ac", PfadA));
        _ereigniszeit += TimeSpan.FromSeconds(2);

        Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x4ac")));
    }

    [Fact]
    public void Track_KapazitaetUeberschritten_VerdraengtAeltestesHandle()
    {
        var tracker = NeuerTracker(kapazitaet: 2);
        tracker.Track(Open(4656, "0x1", PfadA));
        tracker.Track(Open(4656, "0x2", PfadA));
        tracker.Track(Open(4656, "0x3", PfadB));

        Assert.IsType<HandleDeleteUnresolved>(tracker.Track(Delete("0x1")));
        var r = Assert.IsType<HandleDeleteResolved>(tracker.Track(Delete("0x3")));
        Assert.Equal(PfadB, r.Parsed.Event.ObjectName);
        Assert.True(tracker.Count <= 2);
    }

    [Fact]
    public void Konstruktor_UngueltigeOptionen_Wirft()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new HandleTracker(new HandleTrackerOptions(TimeSpan.Zero, 10)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new HandleTracker(new HandleTrackerOptions(Lebensdauer, 0)));
    }
}

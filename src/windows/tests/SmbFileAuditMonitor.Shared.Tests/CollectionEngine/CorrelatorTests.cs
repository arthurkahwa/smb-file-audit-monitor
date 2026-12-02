using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Tabellen- und Szenariotests für die Korrelation FSW ⇄ Security-Log (Spec 3b.4).
/// Zeit wird ausschließlich über <see cref="FakeTimeProvider"/> gesteuert, nie über Sleep.
/// </summary>
public class CorrelatorTests
{
    private const int WindowMs = 2000;
    private const int GraceMs = 8000;
    private const string LocalPath = @"D:\Shares\Finance\Report.xlsx";
    private const string Canonical = @"d:\shares\finance\report.xlsx";

    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly Correlator _sut;

    public CorrelatorTests()
    {
        var normalizer = new PathNormalizer(new Dictionary<string, string>());
        _sut = new Correlator(normalizer, new ActionDecoder(), new CorrelatorOptions(WindowMs, GraceMs), _clock);
    }

    // Für einfache lokale Pfade entspricht der kanonische Schlüssel der Kleinschreibung
    private static LogicalFsEvent Fs(FileAction action, DateTime ts, string path = LocalPath, string? oldPath = null) =>
        new(path.ToLowerInvariant(), path, action, ts, oldPath);

    private static SecurityAuditEvent Sec(SubjectIdentity who, DateTime ts, uint mask = 0x2, int eventId = 4663,
        string objectName = @"\\?\D:\Shares\Finance\Report.xlsx") =>
        new(eventId, objectName, mask, who, ts);

    private void Advance(int ms) => _clock.Advance(TimeSpan.FromMilliseconds(ms));

    // ------------------------------------------------------------------ Paarung

    [Fact]
    public void FswVorSecurity_ImFenster_Matched()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        _sut.AddSecurityEvent(Sec(Alice, T0.AddSeconds(1)));
        Advance(WindowMs);

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(Alice, e.Subject);
        Assert.Equal(FileAction.Update, e.Action);
        Assert.Equal(T0, e.Timestamp);
        Assert.Equal(Canonical, e.CanonicalPath);
        Assert.InRange(e.CorrelationConfidence, 0.5, 1.0);
    }

    [Fact]
    public void SecurityVorFsw_OutOfOrder_Matched()
    {
        _sut.AddSecurityEvent(Sec(Alice, T0));
        _sut.AddFsEvent(Fs(FileAction.Create, T0.AddSeconds(1)));
        Advance(WindowMs);

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(Alice, e.Subject);
        Assert.Equal(FileAction.Create, e.Action);
    }

    [Fact]
    public void ExakteZeitgleichheit_HoechsteKonfidenz()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        _sut.AddSecurityEvent(Sec(Alice, T0));
        Advance(WindowMs);

        Assert.Equal(1.0, Assert.Single(_sut.Drain()).CorrelationConfidence, 3);
    }

    [Fact]
    public void VorAblaufDerSettleZeit_WirdNichtsEmittiert()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        _sut.AddSecurityEvent(Sec(Alice, T0));
        Advance(WindowMs - 1);

        Assert.Empty(_sut.Drain());
    }

    [Fact]
    public void VerspaetetesSecurityEvent_InnerhalbGrace_WirdNochGepaart()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        Advance(5000);
        Assert.Empty(_sut.Drain());

        _sut.AddSecurityEvent(Sec(Alice, T0.AddMilliseconds(300)));
        Advance(WindowMs);

        Assert.Equal(AttributionState.Matched, Assert.Single(_sut.Drain()).AttributionState);
    }

    [Fact]
    public void JedesEreignisWirdGenauEinmalEmittiert()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        _sut.AddSecurityEvent(Sec(Alice, T0));
        Advance(WindowMs);
        Assert.Single(_sut.Drain());

        Advance(GraceMs * 2);
        Assert.Empty(_sut.Drain());
    }

    // ------------------------------------------------------------------ Unmatched-Fallbacks

    [Fact]
    public void FswOhneSecurity_NachGrace_NoSubject()
    {
        _sut.AddFsEvent(Fs(FileAction.Create, T0));
        Advance(GraceMs - 1);
        Assert.Empty(_sut.Drain());

        Advance(1);
        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.NoSubject, e.AttributionState);
        Assert.Null(e.Subject);
        Assert.Equal(0.0, e.CorrelationConfidence);
    }

    [Fact]
    public void SecurityOhneFsw_NachGrace_NoFsEvent()
    {
        _sut.AddSecurityEvent(Sec(Alice, T0));
        Advance(GraceMs - 1);
        Assert.Empty(_sut.Drain());

        Advance(1);
        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.NoFsEvent, e.AttributionState);
        Assert.Equal(Alice, e.Subject);
        Assert.Equal(Canonical, e.CanonicalPath);
        Assert.Equal(FileAction.Update, e.Action);
    }

    public static TheoryData<string, SecurityAuditEvent> NichtPassendeSecurityEvents => new()
    {
        { "anderer Pfad", Sec(Alice, T0.AddSeconds(1), objectName: @"\\?\D:\Shares\Legal\Report.xlsx") },
        { "außerhalb Fenster", Sec(Alice, T0.AddSeconds(3)) },
        { "inkompatible Aktion", Sec(Alice, T0, mask: 0x1) },
    };

    [Theory]
    [MemberData(nameof(NichtPassendeSecurityEvents))]
    public void KeinePaarung_BeideSeitenWerdenEinzelnEmittiert(string szenario, SecurityAuditEvent sec)
    {
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        _sut.AddSecurityEvent(sec);
        Advance(GraceMs);

        var events = _sut.Drain();
        Assert.Equal(2, events.Count);
        Assert.Contains(events, e => e.AttributionState == AttributionState.NoSubject);
        Assert.Contains(events, e => e.AttributionState == AttributionState.NoFsEvent && e.Subject == Alice);
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    // ------------------------------------------------------------------ Kollisionen

    [Fact]
    public void ZweiBenutzerImFenster_Ambiguous_FruehesterGewinnt()
    {
        _sut.AddSecurityEvent(Sec(Bob, T0.AddMilliseconds(500)));
        _sut.AddSecurityEvent(Sec(Alice, T0));
        _sut.AddFsEvent(Fs(FileAction.Update, T0.AddSeconds(1)));
        Advance(WindowMs);

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Ambiguous, e.AttributionState);
        Assert.Equal(Alice, e.Subject);
        Assert.Contains(Bob, e.AmbiguousCandidates);
        Assert.Contains(Alice, e.AmbiguousCandidates);
        Assert.Equal(0.5, e.CorrelationConfidence, 3);
    }

    [Fact]
    public void Kollision_VerbrauchtAlleKandidaten_KeinNachlaufendesNoFsEvent()
    {
        _sut.AddSecurityEvent(Sec(Alice, T0));
        _sut.AddSecurityEvent(Sec(Bob, T0.AddMilliseconds(500)));
        _sut.AddFsEvent(Fs(FileAction.Update, T0.AddSeconds(1)));
        Advance(WindowMs);
        _sut.Drain();

        Advance(GraceMs * 2);
        Assert.Empty(_sut.Drain());
    }

    [Fact]
    public void GleicherBenutzerMehrfach_4656Und4663_EinMatchOhneMehrdeutigkeit()
    {
        _sut.AddSecurityEvent(Sec(Alice, T0, eventId: 4656));
        _sut.AddSecurityEvent(Sec(Alice, T0.AddMilliseconds(10)));
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        Advance(GraceMs * 2);

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Empty(e.AmbiguousCandidates);
    }

    [Fact]
    public void ZweiFswEvents_WerdenGierigInZeitreihenfolgeGepaart()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, T0.AddSeconds(5)));
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        _sut.AddSecurityEvent(Sec(Bob, T0.AddSeconds(5.1)));
        _sut.AddSecurityEvent(Sec(Alice, T0.AddSeconds(0.1)));
        Advance(WindowMs);

        var events = _sut.Drain();
        Assert.Equal(2, events.Count);
        Assert.Equal(Alice, events[0].Subject);
        Assert.Equal(T0, events[0].Timestamp);
        Assert.Equal(Bob, events[1].Subject);
        Assert.All(events, e => Assert.Equal(AttributionState.Matched, e.AttributionState));
    }

    // ------------------------------------------------------------------ Aktionsspezifisch

    [Fact]
    public void Loeschung_Event4660_PaartMitFswDelete()
    {
        _sut.AddFsEvent(Fs(FileAction.Delete, T0));
        _sut.AddSecurityEvent(Sec(Alice, T0, mask: 0x0, eventId: 4660));
        Advance(WindowMs);

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(FileAction.Delete, e.Action);
    }

    [Fact]
    public void Umbenennung_PaartMitDeleteZugriffAufAltenPfad()
    {
        const string newPath = @"D:\Shares\Finance\Renamed.xlsx";
        _sut.AddFsEvent(new LogicalFsEvent(newPath.ToLowerInvariant(), newPath, FileAction.Rename, T0, LocalPath));
        _sut.AddSecurityEvent(Sec(Alice, T0, mask: 0x10000));
        Advance(WindowMs);

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(FileAction.Rename, e.Action);
        Assert.Equal(LocalPath, e.OldPath);
        Assert.Equal(Alice, e.Subject);
    }

    [Fact]
    public void VerschiebenInnerhalbDerFreigabe_PaartMitDeleteZugriffAufAltenPfad()
    {
        // #49: Ziel erhält nur AddFile am Zielordner, das Subjekt stammt aus dem DELETE am Quellobjekt
        const string newPath = @"D:\Shares\Finance\Ordner\Report.xlsx";
        _sut.AddFsEvent(new LogicalFsEvent(newPath.ToLowerInvariant(), newPath, FileAction.Move, T0, LocalPath));
        _sut.AddSecurityEvent(Sec(Alice, T0, mask: 0x10000));
        _sut.AddSecurityEvent(Sec(Alice, T0, mask: 0x2, objectName: @"D:\Shares\Finance\Ordner"));
        Advance(WindowMs);

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(FileAction.Move, e.Action);
        Assert.Equal(LocalPath, e.OldPath);
        Assert.Equal(Alice, e.Subject);
    }

    [Fact]
    public void Berechtigungsaenderung_4670_PaartMitFswUpdate_AktionPermissionChange()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        _sut.AddSecurityEvent(Sec(Alice, T0, mask: 0x0, eventId: 4670));
        Advance(WindowMs);

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal(FileAction.PermissionChange, e.Action);
    }

    [Fact]
    public void NichtDekodierbareMaske_GehtNichtVerloren_NoFsEventOther()
    {
        _sut.AddSecurityEvent(Sec(Alice, T0, mask: 0x20000));
        Advance(GraceMs);

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(FileAction.Other, e.Action);
        Assert.Equal(AttributionState.NoFsEvent, e.AttributionState);
    }

    [Fact]
    public void AusgabeIstNachZeitstempelSortiert()
    {
        _sut.AddSecurityEvent(Sec(Bob, T0.AddSeconds(1), objectName: @"D:\b.txt"));
        _sut.AddSecurityEvent(Sec(Alice, T0, objectName: @"D:\a.txt"));
        Advance(GraceMs);

        var events = _sut.Drain();
        Assert.Equal([T0, T0.AddSeconds(1)], events.Select(e => e.Timestamp));
    }

    // ------------------------------------------------------------------ Flush beim Herunterfahren (#41)

    public static TheoryData<string, bool, bool, AttributionState> FlushFaelle => new()
    {
        { "FSW und Security gepaart", true, true, AttributionState.Matched },
        { "nur FSW", true, false, AttributionState.NoSubject },
        { "nur Security", false, true, AttributionState.NoFsEvent },
    };

    [Theory]
    [MemberData(nameof(FlushFaelle))]
    public void FlushAll_EmittiertSofortOhneWartezeit_GenauEinmal(
        string szenario, bool mitFs, bool mitSec, AttributionState erwartet)
    {
        if (mitFs)
            _sut.AddFsEvent(Fs(FileAction.Update, T0));
        if (mitSec)
            _sut.AddSecurityEvent(Sec(Alice, T0));
        Assert.Empty(_sut.Drain());
        Assert.Equal((mitFs ? 1 : 0) + (mitSec ? 1 : 0), _sut.PendingCount);

        var e = Assert.Single(_sut.FlushAll());
        Assert.Equal(erwartet, e.AttributionState);
        Assert.Equal(mitSec ? Alice : null, e.Subject);
        Assert.Equal(0, _sut.PendingCount);

        // Genau einmal: weder ein zweiter Flush noch ein späterer Drain liefern das Ereignis erneut
        Assert.Empty(_sut.FlushAll());
        Advance(GraceMs);
        Assert.Empty(_sut.Drain());
        Assert.False(string.IsNullOrEmpty(szenario));
    }

    [Fact]
    public void FlushAll_Kollision_BleibtAmbiguous()
    {
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        _sut.AddSecurityEvent(Sec(Alice, T0));
        _sut.AddSecurityEvent(Sec(Bob, T0.AddMilliseconds(100)));

        var e = Assert.Single(_sut.FlushAll());
        Assert.Equal(AttributionState.Ambiguous, e.AttributionState);
        Assert.Equal(Alice, e.Subject);
        Assert.Equal(2, e.AmbiguousCandidates.Count);
    }

    [Fact]
    public void FlushAll_GemischteDateien_AlleNachZeitstempelSortiert()
    {
        _sut.AddSecurityEvent(Sec(Bob, T0.AddSeconds(2), objectName: @"D:\nur-security.txt"));
        _sut.AddFsEvent(Fs(FileAction.Update, T0.AddSeconds(1), path: @"D:\nur-fsw.txt"));
        _sut.AddFsEvent(Fs(FileAction.Update, T0));
        _sut.AddSecurityEvent(Sec(Alice, T0));

        var events = _sut.FlushAll();

        Assert.Equal([T0, T0.AddSeconds(1), T0.AddSeconds(2)], events.Select(e => e.Timestamp));
        Assert.Equal(
            [AttributionState.Matched, AttributionState.NoSubject, AttributionState.NoFsEvent],
            events.Select(e => e.AttributionState));
        Assert.Equal(0, _sut.PendingCount);
    }

    [Fact]
    public void FlushAll_Leer_LiefertNichts()
    {
        Assert.Empty(_sut.FlushAll());
        Assert.Equal(0, _sut.PendingCount);
    }
}

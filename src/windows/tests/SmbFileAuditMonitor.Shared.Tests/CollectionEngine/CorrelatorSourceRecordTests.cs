using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Herkunft der Security-Log-Einträge (RecordId) im korrelierten Ereignis – Grundlage des Scrub-Journals (#25, #42).
/// </summary>
public class CorrelatorSourceRecordTests
{
    private const int WindowMs = 2000;
    private const int GraceMs = 8000;
    private const string LocalPath = @"D:\Shares\Finance\Report.xlsx";

    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly Correlator _sut;

    public CorrelatorSourceRecordTests() =>
        _sut = new Correlator(new PathNormalizer(new Dictionary<string, string>()), new ActionDecoder(),
            new CorrelatorOptions(WindowMs, GraceMs), _clock);

    private static LogicalFsEvent Fs(DateTime ts) => new(LocalPath.ToLowerInvariant(), LocalPath, FileAction.Update, ts);

    private static SecurityAuditEvent Sec(SubjectIdentity who, DateTime ts, long? recordId) =>
        new(4663, @"\\?\" + LocalPath, 0x2, who, ts, recordId);

    [Fact]
    public void Gepaart_TraegtAlleVerbrauchtenRecordIds()
    {
        _sut.AddFsEvent(Fs(T0));
        _sut.AddSecurityEvent(Sec(Alice, T0, 101));
        _sut.AddSecurityEvent(Sec(Alice, T0.AddMilliseconds(100), 102));
        _clock.Advance(TimeSpan.FromMilliseconds(WindowMs));

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Matched, e.AttributionState);
        Assert.Equal([new SecurityRecordRef(101, T0), new SecurityRecordRef(102, T0.AddMilliseconds(100))], e.SourceRecords);
    }

    [Fact]
    public void Kollision_TraegtRecordIdsAllerKandidaten()
    {
        _sut.AddFsEvent(Fs(T0));
        _sut.AddSecurityEvent(Sec(Alice, T0, 7));
        _sut.AddSecurityEvent(Sec(Bob, T0.AddMilliseconds(10), 8));
        _clock.Advance(TimeSpan.FromMilliseconds(WindowMs));

        var e = Assert.Single(_sut.Drain());
        Assert.Equal(AttributionState.Ambiguous, e.AttributionState);
        Assert.Equal([7L, 8L], e.SourceRecords!.Select(r => r.RecordId));
    }

    [Fact]
    public void OhneFswEreignis_TraegtEigeneRecordId()
    {
        _sut.AddSecurityEvent(Sec(Alice, T0, 55));

        var e = Assert.Single(_sut.FlushAll());
        Assert.Equal(AttributionState.NoFsEvent, e.AttributionState);
        Assert.Equal([new SecurityRecordRef(55, T0)], e.SourceRecords);
    }

    [Fact]
    public void OhneSubjekt_UndOhneRecordId_KeineHerkunft()
    {
        _sut.AddFsEvent(Fs(T0));
        _sut.AddSecurityEvent(new SecurityAuditEvent(4663, @"\\?\D:\Shares\Other\x.txt", 0x2, Alice, T0));

        var events = _sut.FlushAll();
        Assert.All(events, e => Assert.Null(e.SourceRecords));
    }

    [Fact]
    public void Parser_UebernimmtRecordIdInsEreignis()
    {
        var xml = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "EventLog", "Fixtures", "4663.xml"));

        var parsed = Assert.IsType<FileAccessParsed>(new SecurityEventXmlParser().Parse(xml));

        Assert.Equal(parsed.RecordId, parsed.Event.RecordId);
    }
}

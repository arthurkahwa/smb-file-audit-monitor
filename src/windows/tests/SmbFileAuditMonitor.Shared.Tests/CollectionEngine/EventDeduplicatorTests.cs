using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Tests für den deterministischen Idempotenzschlüssel (Spec 3b.9).
/// </summary>
public class EventDeduplicatorTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly byte[] Key = "0123456789abcdef0123456789abcdef"u8.ToArray();
    private readonly EventDeduplicator _sut = new(Key, coalesceWindowMs: 750);

    private static CorrelatedEvent Event(
        string path = @"d:\shares\finance\report.xlsx",
        FileAction action = FileAction.Create,
        DateTime? timestamp = null,
        SubjectIdentity? subject = null) =>
        new(path, path, action, timestamp ?? T0, null, subject ?? Alice, AttributionState.Matched, 1.0, []);

    [Fact]
    public void ComputeKey_GleichesEreignis_GleicherSchluessel()
    {
        Assert.Equal(_sut.ComputeKey("FS01", Event()), _sut.ComputeKey("FS01", Event()));
    }

    [Fact]
    public void ComputeKey_IstHexSha256()
    {
        var key = _sut.ComputeKey("FS01", Event());

        Assert.Equal(64, key.Length);
        Assert.Matches("^[0-9a-f]{64}$", key);
    }

    [Fact]
    public void ComputeKey_InnerhalbDesselbenZeitfensters_GleicherSchluessel()
    {
        Assert.Equal(
            _sut.ComputeKey("FS01", Event(timestamp: T0)),
            _sut.ComputeKey("FS01", Event(timestamp: T0.AddMilliseconds(500))));
    }

    [Fact]
    public void ComputeKey_AnderesZeitfenster_AndererSchluessel()
    {
        Assert.NotEqual(
            _sut.ComputeKey("FS01", Event(timestamp: T0)),
            _sut.ComputeKey("FS01", Event(timestamp: T0.AddMilliseconds(800))));
    }

    [Fact]
    public void ComputeKey_ServerGrossKleinschreibung_GleicherSchluessel()
    {
        Assert.Equal(_sut.ComputeKey("FS01", Event()), _sut.ComputeKey("fs01", Event()));
    }

    public static TheoryData<CorrelatedEvent> Abweichungen => new()
    {
        Event(path: @"d:\shares\finance\other.xlsx"),
        Event(action: FileAction.Update),
        Event(subject: new SubjectIdentity("S-1-5-21-1-2-3-1002", @"LAB\bob")),
        new CorrelatedEvent(@"d:\shares\finance\report.xlsx", "x", FileAction.Create, T0, null, null,
            AttributionState.NoSubject, 0, []),
    };

    [Theory]
    [MemberData(nameof(Abweichungen))]
    public void ComputeKey_JedesSchluesselfeldFliesstEin(CorrelatedEvent abweichend)
    {
        Assert.NotEqual(_sut.ComputeKey("FS01", Event()), _sut.ComputeKey("FS01", abweichend));
    }

    [Fact]
    public void ComputeKey_AndererServer_AndererSchluessel()
    {
        Assert.NotEqual(_sut.ComputeKey("FS01", Event()), _sut.ComputeKey("FS02", Event()));
    }

    [Fact]
    public void ComputeKey_IstGeschluesselt_OhneSchluesselNichtNachrechenbar()
    {
        var other = new EventDeduplicator("ffffffffffffffffffffffffffffffff"u8.ToArray(), 750);

        Assert.NotEqual(_sut.ComputeKey("FS01", Event()), other.ComputeKey("FS01", Event()));
    }

    [Fact]
    public void Konstruktor_ZuKurzerSchluessel_WirftException()
    {
        Assert.Throws<ArgumentException>(() => new EventDeduplicator(new byte[16], 750));
    }
}

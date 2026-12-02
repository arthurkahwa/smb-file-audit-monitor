using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>Anreicherung korrelierter Ereignisse um die 5145-Client-Adresse (Spec 3b.4 Punkt 7).</summary>
public sealed class ClientAddressEnricherTests
{
    private const string LocalRoot = @"D:\Shares\Finance";
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));

    private ClientAddressEnricher Create(ClientAddressEnricherOptions? options = null) =>
        new(new PathNormalizer(new Dictionary<string, string>()), options ?? new ClientAddressEnricherOptions(), _clock);

    private static ShareAccessParsed Share(string ip, SubjectIdentity who, DateTime ts, string relative = @"report.xlsx",
        string? localPath = @"\??\" + LocalRoot, long record = 1) =>
        new(ip, 50123, @"\\*\Finance", localPath, relative, 0x2, who, ts, record);

    private static CorrelatedEvent Correlated(SubjectIdentity? who, DateTime ts, string name = "report.xlsx") =>
        new($@"{LocalRoot}\{name}".ToLowerInvariant(), $@"{LocalRoot}\{name}", FileAction.Update, ts, null, who,
            AttributionState.Matched, 1.0, []);

    [Fact]
    public void Treffer_auf_Pfad_Subjekt_und_Fenster_liefert_Adresse()
    {
        var sut = Create();
        Assert.True(sut.Add(Share("192.168.2.15", Alice, T0.AddMilliseconds(300))));

        Assert.Equal("192.168.2.15", sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Kein_Treffer_liefert_null()
    {
        var sut = Create();
        Assert.Null(sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Anderer_Benutzer_trifft_nicht()
    {
        var sut = Create();
        sut.Add(Share("192.168.2.15", Bob, T0));
        Assert.Null(sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Anderer_Pfad_trifft_nicht()
    {
        var sut = Create();
        sut.Add(Share("192.168.2.15", Alice, T0, relative: "other.xlsx"));
        Assert.Null(sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Ausserhalb_des_Fensters_trifft_nicht()
    {
        var sut = Create(new ClientAddressEnricherOptions { WindowMs = 2000 });
        sut.Add(Share("192.168.2.15", Alice, T0.AddMilliseconds(2001)));
        Assert.Null(sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Fenstergrenze_ist_inklusiv()
    {
        var sut = Create(new ClientAddressEnricherOptions { WindowMs = 2000 });
        sut.Add(Share("192.168.2.15", Alice, T0.AddMilliseconds(-2000)));
        Assert.Equal("192.168.2.15", sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Ohne_Subjekt_wird_nicht_angereichert()
    {
        var sut = Create();
        sut.Add(Share("192.168.2.15", Alice, T0));
        Assert.Null(sut.Find(Correlated(null, T0)));
    }

    [Fact]
    public void SID_Vergleich_ignoriert_Gross_Kleinschreibung()
    {
        var sut = Create();
        sut.Add(Share("192.168.2.15", new SubjectIdentity("s-1-5-21-1-2-3-1001", "x"), T0));
        Assert.Equal("192.168.2.15", sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Mehrere_Treffer_naechster_Zeitstempel_gewinnt()
    {
        var sut = Create();
        sut.Add(Share("10.0.0.1", Alice, T0.AddMilliseconds(-1500), record: 1));
        sut.Add(Share("10.0.0.2", Alice, T0.AddMilliseconds(200), record: 2));
        Assert.Equal("10.0.0.2", sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Ungueltige_Adresse_wird_nicht_gepuffert()
    {
        var sut = Create();
        Assert.False(sut.Add(Share("-", Alice, T0)));
        Assert.Equal(0, sut.Count);
        Assert.Null(sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void IPv6_Zone_wird_entfernt()
    {
        var sut = Create();
        sut.Add(Share("fe80::1%12", Alice, T0));
        Assert.Equal("fe80::1", sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Ohne_lokalen_Freigabepfad_wird_ignoriert()
    {
        var sut = Create();
        Assert.False(sut.Add(Share("192.168.2.15", Alice, T0, localPath: null)));
    }

    [Fact]
    public void Freigabewurzel_selbst_trifft_Wurzelereignis()
    {
        var sut = Create();
        sut.Add(Share("192.168.2.15", Alice, T0, relative: ""));
        var root = new CorrelatedEvent(LocalRoot.ToLowerInvariant(), LocalRoot, FileAction.Update, T0, null, Alice,
            AttributionState.Matched, 1, []);
        Assert.Equal("192.168.2.15", sut.Find(root));
    }

    [Fact]
    public void Eintraege_laufen_nach_TTL_ab()
    {
        var sut = Create(new ClientAddressEnricherOptions { TtlMs = 10_000 });
        sut.Add(Share("192.168.2.15", Alice, T0));

        _clock.Advance(TimeSpan.FromMilliseconds(10_001));
        sut.Purge();

        Assert.Equal(0, sut.Count);
        Assert.Null(sut.Find(Correlated(Alice, T0)));
    }

    [Fact]
    public void Treffer_verbraucht_den_Eintrag_nicht()
    {
        var sut = Create();
        sut.Add(Share("192.168.2.15", Alice, T0));
        Assert.NotNull(sut.Find(Correlated(Alice, T0)));
        Assert.NotNull(sut.Find(Correlated(Alice, T0.AddMilliseconds(100))));
    }

    [Fact]
    public void Puffer_ist_begrenzt_aeltester_faellt_zuerst()
    {
        var sut = Create(new ClientAddressEnricherOptions { MaxBuffered = 2 });
        sut.Add(Share("10.0.0.1", Alice, T0, relative: "a.txt", record: 1));
        sut.Add(Share("10.0.0.2", Alice, T0, relative: "b.txt", record: 2));
        sut.Add(Share("10.0.0.3", Alice, T0, relative: "c.txt", record: 3));

        Assert.Equal(2, sut.Count);
        Assert.Null(sut.Find(Correlated(Alice, T0, "a.txt")));
        Assert.Equal("10.0.0.3", sut.Find(Correlated(Alice, T0, "c.txt")));
    }

    [Fact]
    public void Optionen_werden_validiert()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Create(new ClientAddressEnricherOptions { WindowMs = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => Create(new ClientAddressEnricherOptions { TtlMs = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => Create(new ClientAddressEnricherOptions { MaxBuffered = 0 }));
    }
}

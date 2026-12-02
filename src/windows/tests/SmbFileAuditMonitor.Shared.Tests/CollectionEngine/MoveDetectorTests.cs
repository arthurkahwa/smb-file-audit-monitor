using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>Erkennung freigabeübergreifender Verschiebungen (Spec 3b.10).</summary>
public sealed class MoveDetectorTests
{
    private const int ShareA = 10;
    private const int ShareB = 20;
    private const string RootA = @"D:\Shares\A";
    private const string RootB = @"D:\Shares\B";

    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(T0));
    private readonly FakeFileMetadata _metadata = new();

    private MoveDetector Create(MoveDetectorOptions? options = null) =>
        new(_metadata, options ?? new MoveDetectorOptions(), _clock);

    private static CorrelatedEvent Ev(FileAction action, string root, string name, DateTime ts,
        SubjectIdentity? who = null, AttributionState state = AttributionState.Matched, double confidence = 1.0) =>
        new($@"{root}\{name}".ToLowerInvariant(), $@"{root}\{name}", action, ts, null, who ?? Alice, state, confidence, []);

    private CorrelatedEvent Created(string root, string name, long size, DateTime ts, SubjectIdentity? who = null)
    {
        var e = Ev(FileAction.Create, root, name, ts, who);
        _metadata.Sizes[e.CanonicalPath] = size;
        return e;
    }

    /// <summary>Löschung; die Größe ist nur aus einer früheren Beobachtung bekannt.</summary>
    private static CorrelatedEvent Deleted(string root, string name, DateTime ts, SubjectIdentity? who = null) =>
        Ev(FileAction.Delete, root, name, ts, who);

    private void KnownEarlier(MoveDetector sut, int share, string root, string name, long size)
    {
        var earlier = Ev(FileAction.Update, root, name, T0.AddMinutes(-5));
        _metadata.Sizes[earlier.CanonicalPath] = size;
        sut.Observe(share, earlier);
        _metadata.Sizes.Remove(earlier.CanonicalPath);
    }

    [Fact]
    public void Delete_dann_Create_ergibt_Move()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 4096);

        Assert.Empty(sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0)));
        var moves = sut.Observe(ShareB, Created(RootB, "plan.pdf", 4096, T0.AddMilliseconds(400)));

        var move = Assert.Single(moves);
        Assert.Equal(FileAction.Move, move.Action);
        Assert.Equal($@"{RootB}\plan.pdf", move.DisplayPath);
        Assert.Equal($@"{RootB}\plan.pdf".ToLowerInvariant(), move.CanonicalPath);
        Assert.Equal($@"{RootA}\plan.pdf", move.OldPath);
        Assert.Equal(T0.AddMilliseconds(400), move.Timestamp);
        Assert.Equal(Alice, move.Subject);
    }

    [Fact]
    public void Create_dann_Delete_ergibt_Move()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 4096);

        Assert.Empty(sut.Observe(ShareB, Created(RootB, "plan.pdf", 4096, T0)));
        var moves = sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0.AddMilliseconds(300)));

        var move = Assert.Single(moves);
        Assert.Equal($@"{RootB}\plan.pdf", move.DisplayPath);
        Assert.Equal($@"{RootA}\plan.pdf", move.OldPath);
    }

    [Fact]
    public void Dateiname_wird_ohne_Gross_Kleinschreibung_verglichen_auch_bei_anderem_Unterordner()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA + @"\sub", "Plan.PDF", 10);
        sut.Observe(ShareA, Deleted(RootA + @"\sub", "Plan.PDF", T0));
        var moves = sut.Observe(ShareB, Created(RootB, "plan.pdf", 10, T0));
        Assert.Single(moves);
    }

    [Fact]
    public void Gleiche_Freigabe_ist_kein_Move()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0));
        Assert.Empty(sut.Observe(ShareA, Created(RootA + @"\x", "plan.pdf", 10, T0)));
    }

    [Fact]
    public void Andere_Groesse_ist_kein_Move()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0));
        Assert.Empty(sut.Observe(ShareB, Created(RootB, "plan.pdf", 11, T0)));
    }

    [Fact]
    public void Anderer_Name_ist_kein_Move()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0));
        Assert.Empty(sut.Observe(ShareB, Created(RootB, "other.pdf", 10, T0)));
    }

    [Fact]
    public void Ausserhalb_des_Zeitfensters_ist_kein_Move()
    {
        var sut = Create(new MoveDetectorOptions { WindowMs = 5000 });
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0));
        Assert.Empty(sut.Observe(ShareB, Created(RootB, "plan.pdf", 10, T0.AddMilliseconds(5001))));
    }

    [Fact]
    public void Unbekannte_Groesse_der_Loeschung_ergibt_keinen_Move()
    {
        var sut = Create();
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0));
        Assert.Empty(sut.Observe(ShareB, Created(RootB, "plan.pdf", 10, T0)));
    }

    [Fact]
    public void Unbekannte_Groesse_des_Create_ergibt_keinen_Move()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0));
        Assert.Empty(sut.Observe(ShareB, Ev(FileAction.Create, RootB, "plan.pdf", T0)));
    }

    [Fact]
    public void Ein_Delete_paart_hoechstens_ein_Create()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0));

        Assert.Single(sut.Observe(ShareB, Created(RootB, "plan.pdf", 10, T0)));
        Assert.Empty(sut.Observe(ShareB, Created(RootB + @"\copy", "plan.pdf", 10, T0)));
    }

    [Fact]
    public void Naechster_Zeitstempel_gewinnt_bei_mehreren_Loeschungen()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA + @"\x", "plan.pdf", 10);
        KnownEarlier(sut, ShareA, RootA + @"\y", "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA + @"\x", "plan.pdf", T0));
        sut.Observe(ShareA, Deleted(RootA + @"\y", "plan.pdf", T0.AddMilliseconds(900)));

        var move = Assert.Single(sut.Observe(ShareB, Created(RootB, "plan.pdf", 10, T0.AddMilliseconds(1000))));
        Assert.Equal($@"{RootA}\y\plan.pdf", move.OldPath);
    }

    [Fact]
    public void Move_traegt_Subjekt_des_Create()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0, Alice));
        var move = Assert.Single(sut.Observe(ShareB, Created(RootB, "plan.pdf", 10, T0, Bob)));
        Assert.Equal(Bob, move.Subject);
    }

    [Fact]
    public void Move_ohne_Subjekt_am_Create_nimmt_das_der_Loeschung()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0, Alice));
        var create = Created(RootB, "plan.pdf", 10, T0) with
        {
            Subject = null,
            AttributionState = AttributionState.NoSubject,
            CorrelationConfidence = 0,
        };
        var move = Assert.Single(sut.Observe(ShareB, create));
        Assert.Equal(Alice, move.Subject);
    }

    [Fact]
    public void Move_Konfidenz_ist_das_Minimum_beider_Seiten()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Ev(FileAction.Delete, RootA, "plan.pdf", T0, confidence: 0.6));
        var move = Assert.Single(sut.Observe(ShareB, Created(RootB, "plan.pdf", 10, T0)));
        Assert.Equal(0.6, move.CorrelationConfidence);
    }

    [Fact]
    public void Purge_entfernt_abgelaufene_wartende_Ereignisse()
    {
        var sut = Create(new MoveDetectorOptions { WindowMs = 5000 });
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        sut.Observe(ShareA, Deleted(RootA, "plan.pdf", T0));
        Assert.Equal(1, sut.PendingCount);

        _clock.Advance(TimeSpan.FromMilliseconds(5001));
        sut.Purge();
        Assert.Equal(0, sut.PendingCount);
    }

    [Fact]
    public void Nur_Delete_und_Create_werden_gepaart()
    {
        var sut = Create();
        KnownEarlier(sut, ShareA, RootA, "plan.pdf", 10);
        Assert.Empty(sut.Observe(ShareA, Ev(FileAction.Update, RootA, "plan.pdf", T0)));
        Assert.Empty(sut.Observe(ShareB, Ev(FileAction.Read, RootB, "plan.pdf", T0)));
        Assert.Equal(0, sut.PendingCount);
    }

    [Fact]
    public void Optionen_werden_validiert()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Create(new MoveDetectorOptions { WindowMs = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => Create(new MoveDetectorOptions { MaxPending = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => Create(new MoveDetectorOptions { SizeCacheCapacity = 0 }));
    }

    private sealed class FakeFileMetadata : IFileMetadataProvider
    {
        public Dictionary<string, long> Sizes { get; } = [];

        public bool TryGetSize(string canonicalPath, out long size) => Sizes.TryGetValue(canonicalPath, out size);
    }
}

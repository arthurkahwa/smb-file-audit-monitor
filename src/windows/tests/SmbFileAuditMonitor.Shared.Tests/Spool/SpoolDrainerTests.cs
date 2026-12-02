using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Tests.Data;
using SmbFileAuditMonitor.Shared.Tests.Ledger;
using SmbFileAuditMonitor.Shared.Tests.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Spool;

/// <summary>
/// Tests für das Leeren des Spools in die Ledger-DB (Spec 3b.8, 7): kein stiller Verlust,
/// transiente Fehler bleiben im Spool, dauerhafte landen im Dead-Letter.
/// </summary>
public class SpoolDrainerTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);

    private readonly FakeSpool _spool = new();
    private readonly FakeWriter _writer = new();
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1001", @"LAB\alice");
    private static readonly SubjectIdentity Bob = new("S-1-5-21-1-2-3-1002", @"LAB\bob");

    private readonly FakeDeadLetters _deadLetters = new();
    private readonly InMemoryPendingIdentityStore _pending = new();
    private readonly InMemoryDataSubjectStore _subjects = new();

    private readonly CapturingSink _log = new();

    private SpoolDrainer Create(int batchSize = 100) =>
        new(_spool, new SubjectKeyResolver(_pending, _subjects), _writer, _deadLetters,
            ex => ex is TimeoutException or FakeSqlException { Number: 1205 }, batchSize, _log.Logger());

    private List<string> Logged() =>
        _log.Events.Select(e => e.RenderMessage(System.Globalization.CultureInfo.InvariantCulture)).ToList();

    private static PendingAuditEvent Event(int n, string subjectKey = SubjectPseudonymizer.UnknownSubjectKey,
        string? ambiguity = null) => new(
        $"key-{n}", "FS01", 3, 7, $@"D:\f{n}.txt", false, null, "Update", subjectKey, T0, "Matched", 1.0, ambiguity, null);

    // ------------------------------------------------------------------ Pseudonymauflösung (#40)

    [Fact]
    public async Task AusstehendeIdentitaet_WirdUpserted_LedgerErhaeltSubjectId_PufferLeer()
    {
        await _pending.PutAsync("subj-a", Alice, T0, CancellationToken.None);
        _spool.Add(Event(1, "subj-a"), Event(2));

        var result = await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(2, 0, 0), result);
        Assert.Equal([_subjects.IdOf("subj-a")!.Value, InMemoryDataSubjectStore.UnknownId], _writer.Written.Select(e => e.SubjectId));
        Assert.Equal(Alice, _subjects.Rows[_subjects.IdOf("subj-a")!.Value].Identity);
        Assert.Equal(0, _pending.Count);
    }

    [Fact]
    public async Task Mehrdeutigkeit_SchluesselWerdenZuSubjectIdsAufgeloest()
    {
        await _pending.PutAsync("subj-a", Alice, T0, CancellationToken.None);
        await _pending.PutAsync("subj-b", Bob, T0, CancellationToken.None);
        _spool.Add(Event(1, "subj-a", """["subj-a","subj-b"]"""));

        await Create().DrainOnceAsync(CancellationToken.None);

        var e = Assert.Single(_writer.Written);
        Assert.Equal($"[{_subjects.IdOf("subj-a")},{_subjects.IdOf("subj-b")}]", e.CorrelationAmbiguity);
    }

    [Fact]
    public async Task SqlAusfall_NichtsGeschrieben_SpoolUndPufferBleiben()
    {
        await _pending.PutAsync("subj-a", Alice, T0, CancellationToken.None);
        _spool.Add(Event(1, "subj-a"));
        _subjects.Fail = true;

        var result = await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(0, 0, 1, SpoolDrainer.MinimumBackOffAfterTransient), result);
        Assert.Equal(0, _writer.Calls);
        Assert.Equal(1, _pending.Count);
        Assert.Empty(_deadLetters.Items);

        _subjects.Fail = false;
        Assert.Equal(new DrainResult(1, 0, 0), await Create().DrainOnceAsync(CancellationToken.None));
        Assert.Equal(0, _pending.Count);
    }

    [Fact]
    public async Task UnaufloesbarerSchluessel_DeadLetter_RestWirdGeschrieben()
    {
        _spool.Add(Event(1), Event(2, "ohne-identitaet"), Event(3));

        var result = await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(Written: 2, DeadLettered: 1, Pending: 0), result);
        Assert.Equal(["key-1", "key-3"], _writer.Written.Select(e => e.EventKey));
        var dead = Assert.Single(_deadLetters.Items);
        Assert.Equal("key-2", dead.Event.EventKey);
        Assert.Equal("ohne-identitaet", dead.Event.SubjectKey);
    }

    [Fact]
    public async Task LeererSpool_UebertraegtTrotzdemAusstehendeIdentitaeten()
    {
        await _pending.PutAsync("subj-a", Alice, T0, CancellationToken.None);

        await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(0, _pending.Count);
        Assert.NotNull(_subjects.IdOf("subj-a"));
    }

    // ------------------------------------------------------------------ Schreiben

    [Fact]
    public async Task Erfolg_SchreibtUndCommittet()
    {
        _spool.Add(Event(1), Event(2));

        var result = await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(Written: 2, DeadLettered: 0, Pending: 0), result);
        Assert.Equal(["key-1", "key-2"], _writer.Written.Select(e => e.EventKey));
        Assert.Empty(_spool.Items);
    }

    [Fact]
    public async Task LeererSpool_SchreibtNichts()
    {
        var result = await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(0, 0, 0), result);
        Assert.Equal(0, _writer.Calls);
    }

    [Fact]
    public async Task Batchgroesse_WirdEingehalten()
    {
        _spool.Add(Event(1), Event(2), Event(3));

        var result = await Create(batchSize: 2).DrainOnceAsync(CancellationToken.None);

        Assert.Equal(2, result.Written);
        Assert.Equal(1, result.Pending);
    }

    [Fact]
    public async Task TransienterFehler_BleibtImSpool_KeinDeadLetter()
    {
        _spool.Add(Event(1));
        _writer.FailWith = _ => new TimeoutException();

        var result = await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(0, 0, 1), result);
        Assert.Single(_spool.Items);
        Assert.Empty(_deadLetters.Items);
    }

    [Fact]
    public async Task DauerhafterFehler_IsoliertBetroffenesEvent_RestWirdGeschrieben()
    {
        _spool.Add(Event(1), Event(2), Event(3));
        _writer.FailWith = batch => batch.Any(e => e.EventKey == "key-2") ? new InvalidOperationException("CHECK") : null;

        var result = await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(Written: 2, DeadLettered: 1, Pending: 0), result);
        Assert.Equal(["key-1", "key-3"], _writer.Written.Select(e => e.EventKey));
        var dead = Assert.Single(_deadLetters.Items);
        Assert.Equal("key-2", dead.Event.EventKey);
        Assert.Equal(nameof(InvalidOperationException), dead.Reason);
        Assert.Empty(_spool.Items);
    }

    // ------------------------------------------------------------------ Dead-Letter-Grund (Issue #52)

    [Fact]
    public async Task DeadLetterGrund_enthaeltNieMeldungstext()
    {
        _spool.Add(Event(1));
        _writer.FailWith = _ => new InvalidOperationException(@"Konflikt für LAB\alice in \\fs01\Projekte\alice.docx");

        await Create().DrainOnceAsync(CancellationToken.None);

        var dead = Assert.Single(_deadLetters.Items);
        Assert.Equal(nameof(InvalidOperationException), dead.Reason);
        Assert.DoesNotContain("alice", dead.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DeadLetterGrund_SqlFehler_NummerStatusKlasseProzedur_ohneMeldungstext()
    {
        _spool.Add(Event(1));
        _writer.FailWith = _ => new FakeSqlException(50005, 2, 16, "usp_Watcher_WriteEvents");

        await Create().DrainOnceAsync(CancellationToken.None);

        var dead = Assert.Single(_deadLetters.Items);
        Assert.StartsWith(nameof(FakeSqlException), dead.Reason, StringComparison.Ordinal);
        Assert.Contains("SQL-Fehler 50005", dead.Reason, StringComparison.Ordinal);
        Assert.Contains("Status 2", dead.Reason, StringComparison.Ordinal);
        Assert.Contains("Klasse 16", dead.Reason, StringComparison.Ordinal);
        Assert.Contains("Prozedur usp_Watcher_WriteEvents", dead.Reason, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", dead.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DeadLetterGrund_SqlFehlerAlsInnereAusnahme_wirdGefunden()
    {
        _spool.Add(Event(1));
        _writer.FailWith = _ => new InvalidOperationException("Hülle mit alice",
            new FakeSqlException(547, 0, 16, "usp_Watcher_WriteEvents"));

        await Create().DrainOnceAsync(CancellationToken.None);

        var dead = Assert.Single(_deadLetters.Items);
        Assert.StartsWith(nameof(InvalidOperationException), dead.Reason, StringComparison.Ordinal);
        Assert.Contains("SQL-Fehler 547", dead.Reason, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", dead.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DeadLetterSchreibenScheitert_EventBleibtImSpool()
    {
        _spool.Add(Event(1));
        _writer.FailWith = _ => new InvalidOperationException("CHECK");
        _deadLetters.Fail = true;

        var result = await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(0, 0, 1), result);
        Assert.Single(_spool.Items);
    }

    [Fact]
    public async Task TransienterFehlerBeiEinzelwiederholung_RestBleibtImSpool()
    {
        _spool.Add(Event(1), Event(2));
        var calls = 0;
        _writer.FailWith = _ => ++calls switch
        {
            1 => new InvalidOperationException("CHECK"),
            _ => new TimeoutException(),
        };

        var result = await Create().DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(0, 0, 2), result);
        Assert.Equal(2, _spool.Items.Count);
        Assert.Empty(_deadLetters.Items);
    }

    // ------------------------------------------------------------------ Log (Issue #48)

    [Fact]
    public async Task TransienterSqlFehler_LogNenntNummer_EinmalJeStoerung()
    {
        _spool.Add(Event(1));
        _writer.FailWith = _ => new FakeSqlException(1205, 51, 13, "usp_Watcher_WriteEvents");
        var sut = Create();

        await sut.DrainOnceAsync(CancellationToken.None);
        await sut.DrainOnceAsync(CancellationToken.None);

        var text = Assert.Single(Logged());
        Assert.Contains("SQL-Fehler 1205", text, StringComparison.Ordinal);
        Assert.Contains("Status 51", text, StringComparison.Ordinal);
        Assert.Contains("Klasse 13", text, StringComparison.Ordinal);
        Assert.Contains("usp_Watcher_WriteEvents", text, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", text, StringComparison.OrdinalIgnoreCase);

        _writer.FailWith = _ => null;
        await sut.DrainOnceAsync(CancellationToken.None);
        Assert.Equal(2, Logged().Count); // Ende der Störung wird gemeldet
    }

    [Fact]
    public async Task DauerhafterSqlFehler_LogNenntNummerUndHinweis()
    {
        _spool.Add(Event(1));
        _writer.FailWith = _ => new FakeSqlException(50005, 1, 16, "usp_Watcher_WriteEvents");

        await Create().DrainOnceAsync(CancellationToken.None);

        var logged = Logged();
        Assert.NotEmpty(logged);
        Assert.All(logged, t => Assert.DoesNotContain("alice", t, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(logged, t => t.Contains("SQL-Fehler 50005", StringComparison.Ordinal)
            && t.Contains(SqlErrorDescription.Hint(50005)!, StringComparison.Ordinal));
    }

    [Fact]
    public async Task SqlFehlerBeimAufloesen_LogNenntNummer()
    {
        _spool.Add(Event(1, "subj-a"));
        await _pending.PutAsync("subj-a", Alice, T0, CancellationToken.None);
        _subjects.FailWith = new FakeSqlException(1205, 45, 13, "usp_Watcher_UpsertDataSubject");

        await Create().DrainOnceAsync(CancellationToken.None);

        var text = Assert.Single(Logged());
        Assert.Contains("SQL-Fehler 1205", text, StringComparison.Ordinal);
        Assert.Contains("usp_Watcher_UpsertDataSubject", text, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ Fakes

    private sealed class FakeSpool : IDurableSpool
    {
        private long _nextId = 1;
        public List<SpooledEvent> Items { get; } = [];
        public long Depth => Items.Count;
        public bool IsAboveHighWaterMark => false;

        public void Add(params PendingAuditEvent[] events)
        {
            foreach (var e in events)
                Items.Add(new SpooledEvent(_nextId++, e));
        }

        public Task EnqueueAsync(PendingAuditEvent e, CancellationToken ct)
        {
            Add(e);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<SpooledEvent>> DequeueBatchAsync(int max, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<SpooledEvent>>(Items.Take(max).ToList());

        public Task CommitAsync(IEnumerable<long> ids, CancellationToken ct)
        {
            var set = ids.ToHashSet();
            Items.RemoveAll(i => set.Contains(i.Id));
            return Task.CompletedTask;
        }
    }

    private sealed class FakeWriter : IAuditEventWriter
    {
        public Func<IReadOnlyList<LedgerAuditEvent>, Exception?> FailWith { get; set; } = _ => null;
        public List<LedgerAuditEvent> Written { get; } = [];
        public int Calls { get; private set; }

        public Task<int> WriteBatchAsync(IReadOnlyList<LedgerAuditEvent> batch, CancellationToken ct)
        {
            Calls++;
            if (FailWith(batch) is { } ex)
                throw ex;
            Written.AddRange(batch);
            return Task.FromResult(batch.Count);
        }
    }

    private sealed class FakeDeadLetters : IDeadLetterSink
    {
        public bool Fail { get; set; }
        public List<(PendingAuditEvent Event, string Reason)> Items { get; } = [];

        public Task WriteAsync(PendingAuditEvent e, string reason, CancellationToken ct)
        {
            if (Fail)
                throw new InvalidOperationException("Dead-Letter nicht erreichbar");
            Items.Add((e, reason));
            return Task.CompletedTask;
        }
    }
}

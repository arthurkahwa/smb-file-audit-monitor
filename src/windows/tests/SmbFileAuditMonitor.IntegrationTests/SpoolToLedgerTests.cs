using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Spool;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Ende-zu-Ende: SQLite-Spool und verschlüsselter Identitätspuffer → SpoolDrainer → DataSubjects, Ledger
/// bzw. Dead-Letter (Spec 3b.8, 7, #40).
/// </summary>
[Collection(SqlCollection.Name)]
public sealed class SpoolToLedgerTests(SqlServerFixture db) : IDisposable
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Directory.CreateTempSubdirectory("sfam-e2e-").FullName;

    private readonly AesGcmIdentityProtector _protector = new(new byte[32]);

    public void Dispose()
    {
        _protector.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private static PendingAuditEvent Event(int shareId, string subjectKey = SubjectPseudonymizer.UnknownSubjectKey) => new(
        Guid.NewGuid().ToString("N"), "FS01", 0, shareId, @"D:\Shares\Finance\x.txt", false, null,
        "Update", subjectKey, T0, "NoSubject", 0, null, null);

    private Task<PendingAuditEvent> EventAsync(int shareId) => Task.FromResult(Event(shareId) with { MonitoredServerId = db.ServerId });

    private SqlitePendingIdentityStore OpenIdentities() =>
        new(new PendingIdentityStoreOptions { Path = Path.Combine(_dir, "identities.db") }, _protector);

    private SpoolDrainer Drainer(IDurableSpool spool, IPendingIdentityStore identities) => new(
        spool, new SubjectKeyResolver(identities, new SqlDataSubjectStore(db.ConnectionString)),
        new SqlAuditEventWriter(db.ConnectionString), new SqlDeadLetterSink(db.ConnectionString), SqlTransientErrors.IsTransient);

    private static SubjectIdentity NewIdentity() =>
        new($"S-1-5-21-9-9-9-{Random.Shared.Next(10_000, 99_999)}", @"LAB\" + Guid.NewGuid().ToString("N")[..8]);

    [Fact]
    public async Task Drain_AusstehendeIdentitaet_LandetInDataSubjects_LedgerMitSubjectId_PufferLeer()
    {
        using var spool = new SqliteDurableSpool(new SpoolOptions { Path = Path.Combine(_dir, "spool.db") });
        using var identities = OpenIdentities();
        var who = NewIdentity();
        var key = Guid.NewGuid().ToString("N");
        await identities.PutAsync(key, who, T0, CancellationToken.None);
        var e = Event(db.ShareId, key) with { MonitoredServerId = db.ServerId };
        await spool.EnqueueAsync(e, CancellationToken.None);

        var result = await Drainer(spool, identities).DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(1, 0, 0), result);
        var id = await db.ScalarAsync<long>("SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = @k", ("@k", key));
        Assert.Equal(who.UserName, await db.ScalarAsync<string>("SELECT UserName FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(id, await db.ScalarAsync<long>("SELECT SubjectId FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", e.EventKey)));
        Assert.Equal(0, identities.Count);
    }

    [Fact]
    public async Task Drain_GeschreddertesSubjekt_ErhaeltKeineIdentitaetZurueck()
    {
        using var spool = new SqliteDurableSpool(new SpoolOptions { Path = Path.Combine(_dir, "spool.db") });
        using var identities = OpenIdentities();
        var who = NewIdentity();
        var key = Guid.NewGuid().ToString("N");
        var id = await new SqlDataSubjectStore(db.ConnectionString).UpsertAsync(key, who, T0, CancellationToken.None);
        await db.ScalarAsync<int>(
            "UPDATE dbo.DataSubjects SET UserName = NULL, DisplayName = NULL, Sid = NULL, ErasedOn = SYSUTCDATETIME() WHERE Id = @id; SELECT 0",
            ("@id", id));

        // Nach dem Shred erneut erfasst: Identität liegt nur im Puffer
        await identities.PutAsync(key, who, T0.AddDays(1), CancellationToken.None);
        var e = Event(db.ShareId, key) with { MonitoredServerId = db.ServerId };
        await spool.EnqueueAsync(e, CancellationToken.None);

        Assert.Equal(new DrainResult(1, 0, 0), await Drainer(spool, identities).DrainOnceAsync(CancellationToken.None));

        Assert.Equal(DBNull.Value, await db.ScalarAsync<object>("SELECT UserName FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(DBNull.Value, await db.ScalarAsync<object>("SELECT Sid FROM dbo.DataSubjects WHERE Id = @id", ("@id", id)));
        Assert.Equal(id, await db.ScalarAsync<long>("SELECT SubjectId FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", e.EventKey)));
        Assert.Equal(0, identities.Count);
    }

    [Fact]
    public async Task Drain_SchreibtGueltigeEvents_SondertFehlerhaftesAb_SpoolLeer()
    {
        using var spool = new SqliteDurableSpool(new SpoolOptions { Path = Path.Combine(_dir, "spool.db") });
        var good1 = await EventAsync(db.ShareId);
        var bad = await EventAsync(shareId: -1);
        var good2 = await EventAsync(db.ShareId);
        foreach (var e in new[] { good1, bad, good2 })
            await spool.EnqueueAsync(e, CancellationToken.None);

        using var identities = OpenIdentities();
        var drainer = Drainer(spool, identities);
        var result = await drainer.DrainOnceAsync(CancellationToken.None);

        Assert.Equal(new DrainResult(Written: 2, DeadLettered: 1, Pending: 0), result);
        foreach (var e in new[] { good1, good2 })
            Assert.Equal(1, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", e.EventKey)));
        Assert.Equal(1, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.DeadLetterEvents WHERE RawPayloadJson LIKE @p", ("@p", $"%{bad.EventKey}%")));
    }
}

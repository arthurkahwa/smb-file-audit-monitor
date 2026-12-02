using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Events;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Ereignisprotokoll-Abfrage gegen das echte Ledger-Schema (Issue #26): Filter, Keyset-Paging,
/// Tail nach Wasserzeichen und der Nachweis, dass keine Klaridentität im Ergebnis landet.
/// </summary>
[Collection(SqlCollection.Name)]
public class EventLogQueryTests(SqlServerFixture db)
{
    private const string LeakUser = @"LAB\alice.leak";
    private const string LeakSid = "S-1-5-21-111-222-333-LEAK";

    private static readonly DateTime Base = new(2026, 1, 1, 8, 0, 0, DateTimeKind.Utc);

    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private EfEventLogQuery Query(out FileAuditReadDbContext ctx)
    {
        ctx = new FileAuditReadDbContext(new DbContextOptionsBuilder<FileAuditReadDbContext>().UseSqlServer(db.ConnectionString).Options);
        return new EfEventLogQuery(ctx);
    }

    /// <summary>Legt Server und Freigabe mit eindeutigem Namen an, damit Tests sich nicht stören.</summary>
    private async Task<(int ServerId, int ShareId, long SubjectId)> ScopeAsync()
    {
        var tag = Guid.NewGuid().ToString("N")[..8];
        var serverId = await db.ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, RegisteredOn) OUTPUT inserted.Id VALUES (@m, NEWID(), @m, SYSUTCDATETIME())",
            ("@m", "SRV" + tag));
        var shareId = await db.ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, CreatedOn) OUTPUT inserted.Id VALUES (@s, @u, N'D:\\x', @d, SYSUTCDATETIME())",
            ("@s", serverId), ("@u", $@"\\SRV{tag}\Daten"), ("@d", "Daten" + tag));
        var subjectId = await db.ScalarAsync<long>(
            "INSERT INTO dbo.DataSubjects (SubjectKey, UserName, DisplayName, Sid, FirstSeen, LastSeen) OUTPUT inserted.Id VALUES (@k, @u, N'Alice Leak', @sid, SYSUTCDATETIME(), SYSUTCDATETIME())",
            ("@k", "KEY" + tag), ("@u", LeakUser), ("@sid", LeakSid));
        return (serverId, shareId, subjectId);
    }

    private Task<long> InsertAsync(int serverId, int shareId, long subjectId, int minute, string action = "Create",
        string attribution = "Matched", string? risk = null, DateTime? ingest = null) =>
        InsertCoreAsync(serverId, shareId, subjectId, Base.AddMinutes(minute), action, attribution, risk, ingest);

    private async Task<long> InsertCoreAsync(int serverId, int shareId, long subjectId, DateTime ts, string action, string attribution, string? risk, DateTime? ingest)
    {
        var id = await db.ScalarAsync<long>("""
            INSERT INTO dbo.FileAuditEvents
                (FilePath, Action, SubjectId, Timestamp, IngestTime, MachineName, MonitoredShareId, MonitoredServerId,
                 AttributionState, CorrelationConfidence, EventKey, ClientIpAddress)
            OUTPUT inserted.Id
            VALUES (N'\\SRV\Daten\a.xlsx', @a, @sub, @ts, ISNULL(@ing, SYSUTCDATETIME()), N'SRV', @sh, @sv, @att, 0.9, @k, N'10.9.9.9')
            """, ("@a", action), ("@sub", subjectId), ("@ts", ts), ("@ing", ingest), ("@sh", shareId), ("@sv", serverId), ("@att", attribution),
            ("@k", Guid.NewGuid().ToString("N")));
        if (risk is not null)
        {
            await db.ScalarAsync<int>(
                "INSERT INTO dbo.FileAuditEventScores (FileAuditEventId, AnomalyScore, RiskLevel, IsSuspicious, ScoredOn, ModelVersion) VALUES (@id, 0.8, @r, 1, SYSUTCDATETIME(), N'1.0'); SELECT 0",
                ("@id", id), ("@r", risk));
        }

        return id;
    }

    private static EventFilter Filter(int? serverId = null, int? shareId = null, string? action = null, string? attribution = null,
        DateTime? from = null, DateTime? to = null, long? subjectId = null, long? before = null, int pageSize = 50) =>
        new(serverId, shareId, action, attribution, from, to, subjectId, before, pageSize);

    [Fact]
    public async Task Seiten_sind_absteigend_nach_Id_ohne_Luecke_und_Doppelung()
    {
        var (sv, sh, sub) = await ScopeAsync();
        var ids = new List<long>();
        for (var i = 0; i < 25; i++)
        {
            ids.Add(await InsertAsync(sv, sh, sub, i));
        }

        var q = Query(out var ctx);
        await using var disposeCtx = ctx;
        var seen = new List<long>();
        long? cursor = null;
        var pages = 0;
        do
        {
            var page = await q.GetPageAsync(Filter(serverId: sv, before: cursor, pageSize: 10), CancellationToken.None);
            seen.AddRange(page.Items.Select(e => e.Id));
            cursor = page.NextCursor;
            pages++;
        }
        while (cursor is not null);

        Assert.Equal(3, pages);
        Assert.Equal(ids.OrderByDescending(x => x).ToArray(), seen.ToArray());
    }

    [Fact]
    public async Task Filter_greifen_einzeln_und_kombiniert()
    {
        var (sv, sh, sub) = await ScopeAsync();
        var (sv2, sh2, _) = await ScopeAsync();
        var create = await InsertAsync(sv, sh, sub, 1, "Create");
        var delete = await InsertAsync(sv, sh, sub, 2, "Delete", "NoSubject");
        var rename = await InsertAsync(sv, sh, sub, 3, "Rename", "Ambiguous", risk: "High");
        _ = await InsertAsync(sv2, sh2, sub, 4, "Create");

        var q = Query(out var ctx);
        await using var disposeCtx = ctx;
        async Task<long[]> Ids(EventFilter f) => (await q.GetPageAsync(f, CancellationToken.None)).Items.Select(e => e.Id).OrderBy(x => x).ToArray();

        Assert.Equal([create, delete, rename], await Ids(Filter(serverId: sv)));
        Assert.Equal([create, delete, rename], await Ids(Filter(shareId: sh)));
        Assert.Equal([delete], await Ids(Filter(serverId: sv, action: "Delete")));
        Assert.Equal([rename], await Ids(Filter(serverId: sv, attribution: "Ambiguous")));
        Assert.Equal([delete, rename], await Ids(Filter(serverId: sv, from: Base.AddMinutes(2), to: Base.AddMinutes(3))));
        Assert.Equal([create, delete, rename], await Ids(Filter(serverId: sv, subjectId: sub)));
        Assert.Empty(await Ids(Filter(serverId: sv, subjectId: 987654321)));
        Assert.Equal([delete], await Ids(Filter(serverId: sv, action: "Delete", attribution: "NoSubject", subjectId: sub)));
    }

    [Fact]
    public async Task Risiko_ist_nullbar_und_stammt_aus_den_Scores()
    {
        var (sv, sh, sub) = await ScopeAsync();
        var plain = await InsertAsync(sv, sh, sub, 1);
        var scored = await InsertAsync(sv, sh, sub, 2, risk: "Critical");

        var q = Query(out var ctx);
        await using var disposeCtx = ctx;
        var page = await q.GetPageAsync(Filter(serverId: sv), CancellationToken.None);

        Assert.Null(page.Items.Single(e => e.Id == plain).RiskLevel);
        Assert.Null(page.Items.Single(e => e.Id == plain).AnomalyScore);
        var s = page.Items.Single(e => e.Id == scored);
        Assert.Equal("Critical", s.RiskLevel);
        Assert.Equal(0.8, s.AnomalyScore);
        Assert.True(s.IsSuspicious);
        Assert.Equal(DateTimeOffset.UnixEpoch.Offset, s.Timestamp.Offset); // UTC
        Assert.Equal(Base.AddMinutes(2), s.Timestamp.UtcDateTime);
    }

    [Fact]
    public async Task Ergebnis_enthaelt_weder_Benutzername_noch_Sid_noch_Client_IP_und_wird_nicht_getrackt()
    {
        var (sv, sh, sub) = await ScopeAsync();
        await InsertAsync(sv, sh, sub, 1, risk: "Low");

        var q = Query(out var ctx);
        await using var disposeCtx = ctx;
        var page = await q.GetPageAsync(Filter(serverId: sv), CancellationToken.None);
        var lookups = await q.GetLookupsAsync(CancellationToken.None);
        var json = JsonSerializer.Serialize(page, Web)
            + JsonSerializer.Serialize(lookups, Web);

        Assert.Single(page.Items);
        Assert.Equal(sub, page.Items[0].SubjectId);
        foreach (var secret in new[] { "alice", "Alice", "LEAK", LeakSid, "10.9.9.9" })
        {
            Assert.DoesNotContain(secret, json, StringComparison.Ordinal);
        }

        Assert.Empty(ctx.ChangeTracker.Entries());
    }

    [Fact]
    public async Task Tail_liefert_nur_neuere_Zeilen_aufsteigend_begrenzt_und_nach_Sichtbarkeit()
    {
        var (sv, sh, sub) = await ScopeAsync();
        var old = DateTime.UtcNow.AddMinutes(-10);
        var a = await InsertAsync(sv, sh, sub, 1, ingest: old);
        var b = await InsertAsync(sv, sh, sub, 2, ingest: old);
        var c = await InsertAsync(sv, sh, sub, 3, ingest: old);
        var fresh = await InsertAsync(sv, sh, sub, 4); // IngestTime = jetzt

        var q = Query(out var ctx);
        await using var disposeCtx = ctx;
        var cutoff = DateTime.UtcNow.AddMinutes(-1);

        var rows = await q.ReadAfterAsync(a, 2, cutoff, CancellationToken.None);
        var all = await q.ReadAfterAsync(a - 1, 100, DateTime.UtcNow.AddMinutes(1), CancellationToken.None);

        Assert.Equal([b, c], rows.Select(r => r.Id).ToArray());
        Assert.Contains(fresh, all.Select(r => r.Id));
        Assert.DoesNotContain(fresh, (await q.ReadAfterAsync(a, 100, cutoff, CancellationToken.None)).Select(r => r.Id));
        Assert.True(await q.GetMaxIdAsync(CancellationToken.None) >= fresh);
    }

    [Fact]
    public async Task Lookups_enthalten_Server_und_Freigaben()
    {
        var (sv, sh, _) = await ScopeAsync();

        var q = Query(out var ctx);
        await using var disposeCtx = ctx;
        var lookups = await q.GetLookupsAsync(CancellationToken.None);

        Assert.Contains(lookups.Servers, s => s.Id == sv);
        Assert.Contains(lookups.Shares, s => s.Id == sh && s.ServerId == sv);
    }
}

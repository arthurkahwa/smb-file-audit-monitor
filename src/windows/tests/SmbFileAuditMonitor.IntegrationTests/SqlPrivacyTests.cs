using System.Text;
using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// DSGVO-Compliance (Issue #29) gegen echtes SQL Server: Shred mit Legal Hold / offenem Antrag, Retention-Job,
/// Auskunftsexport und Leak-Sink – nach dem Shred darf die Klaridentität nirgends mehr auftauchen.
/// </summary>
[Collection(SqlCollection.Name)]
public class SqlPrivacyTests(SqlServerFixture db)
{
    private static readonly DateTime Old = new(2020, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private readonly SqlDataSubjectAdminStore _store = new(db.ConnectionString);
    private readonly SqlAppAuditLog _audit = new(db.ConnectionString);

    private sealed record Seeded(long Id, string UserName, string Sid);

    private async Task<Seeded> SeedAsync(DateTime eventOn)
    {
        var tag = Guid.NewGuid().ToString("N");
        var user = $@"LAB\leak{tag}";
        var sid = $"S-1-5-21-{tag}";
        var id = await new SqlDataSubjectStore(db.ConnectionString)
            .UpsertAsync(tag, new SubjectIdentity(sid, user), eventOn, CancellationToken.None);
        await db.ScalarAsync<int>($"""
            INSERT INTO dbo.FileAuditEvents
                (FilePath, Action, SubjectId, Timestamp, MachineName, MonitoredShareId, MonitoredServerId,
                 AttributionState, CorrelationConfidence, EventKey)
            VALUES (N'\\FS01\Finance\{tag}.xlsx', N'Update', @s, @t, N'FS01', {db.ShareId}, {db.ServerId}, N'Matched', 0.9, @k);
            SELECT 0
            """, ("@s", id), ("@t", eventOn), ("@k", tag));
        return new Seeded(id, user, sid);
    }

    private Task<int> SetAsync(string sql, long id) => db.ScalarAsync<int>(sql + "; SELECT 0", ("@id", id));

    [Fact]
    public async Task Shred_entfernt_Identitaet_und_laesst_Id_und_Ledger_unveraendert()
    {
        var s = await SeedAsync(Old);

        Assert.Equal(ShredOutcome.Shredded, await _store.ShredAsync(s.Id, CancellationToken.None));

        var row = await _store.GetAsync(s.Id, CancellationToken.None);
        Assert.Null(row!.UserName);
        Assert.Null(row.Sid);
        Assert.NotNull(row.ErasedOn);
        Assert.Equal(1, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE SubjectId = @id", ("@id", s.Id)));
        Assert.Equal(ShredOutcome.AlreadyErased, await _store.ShredAsync(s.Id, CancellationToken.None));
    }

    [Fact]
    public async Task Shred_wird_von_LegalHold_und_offenem_Antrag_blockiert()
    {
        var held = await SeedAsync(Old);
        await SetAsync("UPDATE dbo.DataSubjects SET LegalHold = 1 WHERE Id = @id", held.Id);
        var asked = await SeedAsync(Old);
        await SetAsync(
            "INSERT INTO dbo.DataSubjectRequests (RequestType, SubjectId, RequestedFor, RequestedByAdmin, RequestedOn, DueOn) VALUES (N'Access', @id, N'x', N'admin', SYSUTCDATETIME(), SYSUTCDATETIME())",
            asked.Id);

        Assert.Equal(ShredOutcome.LegalHold, await _store.ShredAsync(held.Id, CancellationToken.None));
        Assert.Equal(ShredOutcome.OpenRequest, await _store.ShredAsync(asked.Id, CancellationToken.None));
        Assert.Equal(held.UserName, (await _store.GetAsync(held.Id, CancellationToken.None))!.UserName);
        Assert.Equal(asked.UserName, (await _store.GetAsync(asked.Id, CancellationToken.None))!.UserName);

        await SetAsync("UPDATE dbo.DataSubjectRequests SET Status = N'Fulfilled' WHERE SubjectId = @id", asked.Id);
        Assert.Equal(ShredOutcome.Shredded, await _store.ShredAsync(asked.Id, CancellationToken.None));
    }

    [Fact]
    public async Task Shred_Systemsubjekte_sind_geschuetzt_und_unbekannte_Id_ist_NotFound()
    {
        var unknown = await new SqlDataSubjectStore(db.ConnectionString).FindIdAsync("UNKNOWN", CancellationToken.None);

        Assert.Equal(ShredOutcome.Reserved, await _store.ShredAsync(unknown!.Value, CancellationToken.None));
        Assert.Equal(ShredOutcome.NotFound, await _store.ShredAsync(long.MaxValue, CancellationToken.None));
    }

    [Fact]
    public async Task Eligible_nur_abgelaufene_ohne_Hold_und_ohne_offenen_Antrag()
    {
        var expired = await SeedAsync(Old);
        var recent = await SeedAsync(DateTime.UtcNow.AddDays(-1));
        var held = await SeedAsync(Old);
        await SetAsync("UPDATE dbo.DataSubjects SET LegalHold = 1 WHERE Id = @id", held.Id);

        var eligible = await _store.ListShredEligibleAsync(RetentionJob.DefaultRetentionDays, CancellationToken.None);

        Assert.Contains(expired.Id, eligible);
        Assert.DoesNotContain(recent.Id, eligible);
        Assert.DoesNotContain(held.Id, eligible);
    }

    [Fact]
    public async Task RetentionJob_schreddert_und_protokolliert_ohne_Klaridentitaet()
    {
        var expired = await SeedAsync(Old);
        var job = new RetentionJob(new OnlyThese(_store, expired.Id), _audit);

        var result = await job.RunAsync(CancellationToken.None);

        Assert.Equal(new RetentionResult(1, 1, 0), result);
        var detail = await db.ScalarAsync<string>(
            "SELECT TOP 1 Detail FROM dbo.AppAuditLog WHERE Action = N'ErasureExecuted' AND ResourceId = @r",
            ("@r", expired.Id.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        Assert.DoesNotContain("leak", detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DsarExport_enthaelt_Ereignisse_des_Betroffenen()
    {
        var s = await SeedAsync(Old);
        var subject = (await _store.GetAsync(s.Id, CancellationToken.None))!;
        var events = await _store.ReadEventsAsync(s.Id, CancellationToken.None);

        var json = DsarExport.ToJson(subject, events, DateTimeOffset.UtcNow);

        Assert.Single(events);
        Assert.Contains(s.UserName.Replace(@"\", @"\\", StringComparison.Ordinal), json, StringComparison.Ordinal);
        Assert.Contains("%PDF-1.4", Encoding.Latin1.GetString(DsarExport.ToPdf(subject, events, DateTimeOffset.UtcNow)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task LeakSink_nach_Shred_findet_Identitaet_weder_in_Tabellen_noch_in_Ausgaben()
    {
        var s = await SeedAsync(Old);
        var sink = new StringBuilder();
        var resolver = new SubjectIdentityResolver(_store, new TeeAuditLog(_audit, sink));

        // Betrieb vor dem Shred (Auflösung, Abweisung, Export) – danach Shred
        await resolver.ResolveAsync(@"LAB\auditor", true, s.Id, null, CancellationToken.None);
        await resolver.ResolveAsync(@"LAB\mallory", false, s.Id, "10.0.0.9", CancellationToken.None);
        Assert.Equal(ShredOutcome.Shredded, await _store.ShredAsync(s.Id, CancellationToken.None));

        // Ausgaben nach dem Shred
        var after = await resolver.ResolveAsync(@"LAB\auditor", true, s.Id, null, CancellationToken.None);
        var subject = (await _store.GetAsync(s.Id, CancellationToken.None))!;
        var events = await _store.ReadEventsAsync(s.Id, CancellationToken.None);
        sink.Append(DsarExport.ToJson(subject, events, DateTimeOffset.UtcNow));
        sink.Append(Encoding.Latin1.GetString(DsarExport.ToPdf(subject, events, DateTimeOffset.UtcNow)));

        Assert.Equal(ResolutionStatus.Erased, after.Status);
        Assert.DoesNotContain(s.UserName, sink.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(s.Sid, sink.ToString(), StringComparison.Ordinal);
        Assert.Empty(await TablesContainingAsync(s.UserName));
        Assert.Empty(await TablesContainingAsync(s.Sid));
    }

    // Durchsucht jede Zeichenspalte jeder Benutzertabelle (auch Ledger-Verlaufstabellen) nach dem Wert
    private async Task<List<string>> TablesContainingAsync(string needle)
    {
        await using var connection = new SqlConnection(db.ConnectionString);
        await connection.OpenAsync();
        var columns = new List<(string Table, string Column)>();
        await using (var cmd = new SqlCommand(
            """
            SELECT s.name + N'.' + t.name, c.name
              FROM sys.columns c JOIN sys.tables t ON t.object_id = c.object_id JOIN sys.schemas s ON s.schema_id = t.schema_id
              JOIN sys.types ty ON ty.user_type_id = c.user_type_id
             WHERE ty.name IN (N'nvarchar', N'varchar', N'nchar', N'char') AND t.is_ms_shipped = 0
            """, connection))
        await using (var reader = await cmd.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync())
                columns.Add((reader.GetString(0), reader.GetString(1)));
        }

        var hits = new List<string>();
        foreach (var (table, column) in columns)
        {
            await using var q = new SqlCommand($"SELECT COUNT(*) FROM {table} WHERE [{column}] LIKE @p", connection);
            q.Parameters.AddWithValue("@p", "%" + needle.Replace("[", "[[]", StringComparison.Ordinal) + "%");
            if ((int)(await q.ExecuteScalarAsync())! > 0)
                hits.Add($"{table}.{column}");
        }

        return hits;
    }

    /// <summary>Beschränkt den Job auf die Test-Subjekte, damit andere Tests unberührt bleiben.</summary>
    private sealed class OnlyThese(IDataSubjectAdminStore inner, params long[] ids) : IDataSubjectAdminStore
    {
        public Task<SubjectRecord?> GetAsync(long subjectId, CancellationToken ct) => inner.GetAsync(subjectId, ct);

        public Task<IReadOnlyDictionary<long, SubjectRecord>> GetManyAsync(IReadOnlyCollection<long> subjectIds, CancellationToken ct) =>
            inner.GetManyAsync(subjectIds, ct);

        public Task<IReadOnlyList<SubjectRecord>> ListActiveAsync(int limit, CancellationToken ct) => inner.ListActiveAsync(limit, ct);

        public Task<ShredOutcome> ShredAsync(long subjectId, CancellationToken ct) => inner.ShredAsync(subjectId, ct);

        public async Task<IReadOnlyList<long>> ListShredEligibleAsync(int retentionDays, CancellationToken ct) =>
            [.. (await inner.ListShredEligibleAsync(retentionDays, ct)).Where(ids.Contains)];

        public Task<IReadOnlyList<DsarEvent>> ReadEventsAsync(long subjectId, CancellationToken ct) => inner.ReadEventsAsync(subjectId, ct);
    }

    /// <summary>Schreibt ins echte Log und fängt jeden Eintrag zusätzlich im Leak-Sink ab.</summary>
    private sealed class TeeAuditLog(IAppAuditLog inner, StringBuilder sink) : IAppAuditLog
    {
        public Task WriteAsync(AppAuditEntry entry, CancellationToken ct)
        {
            sink.AppendJoin('|', entry.Action, entry.ResourceId, entry.Detail, entry.Result, entry.SourceIpAddress).AppendLine();
            return inner.WriteAsync(entry, ct);
        }
    }
}

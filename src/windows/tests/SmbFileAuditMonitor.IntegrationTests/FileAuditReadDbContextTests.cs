using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Models;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Beweist das EF-Mapping des Lesekontexts gegen eine frische Datenbank aus
/// <c>src/windows/sql/init-database.sql</c> (Issue #16): jede Tabelle abfragbar, kein Drift zwischen
/// Modell und DDL, und das Append-only-Ledger ist über EF nicht beschreibbar.
/// </summary>
[Collection(SqlCollection.Name)]
public class FileAuditReadDbContextTests(SqlServerFixture db)
{
    private FileAuditReadDbContext NewContext() =>
        new(new DbContextOptionsBuilder<FileAuditReadDbContext>().UseSqlServer(db.ConnectionString).Options);

    [Fact]
    public async Task JedesDbSet_IstGegenDasDdl_Abfragbar()
    {
        await using var ctx = NewContext();

        // SELECT über alle gemappten Spalten: jede fehlende oder falsch benannte Spalte wirft hier
        await ctx.DataSubjects.ToListAsync();
        await ctx.MonitoredServers.ToListAsync();
        await ctx.MonitoredShares.ToListAsync();
        await ctx.FileAuditEvents.ToListAsync();
        await ctx.FileAuditEventScores.ToListAsync();
        await ctx.DeadLetterEvents.ToListAsync();
        await ctx.ReconciliationScanRecords.ToListAsync();
        await ctx.AuditConfigCheckRecords.ToListAsync();
        await ctx.AppAuditLog.ToListAsync();
        await ctx.DataSubjectRequests.ToListAsync();
        await ctx.RetentionPolicies.ToListAsync();
        await ctx.EventLogScrubRecords.ToListAsync();
        await ctx.MlModelMetadata.ToListAsync();
        await ctx.LedgerVerificationRecords.ToListAsync();

        // Seed-Zeilen aus dem Skript: reserviertes Subjekt und Standard-Aufbewahrung
        Assert.NotEmpty(await ctx.DataSubjects.ToListAsync());
        Assert.NotEmpty(await ctx.RetentionPolicies.ToListAsync());
    }

    [Fact]
    public async Task FileAuditEvent_MitNavigationen_UndScore_WirdGelesen()
    {
        var key = Guid.NewGuid().ToString("N");
        var subjectId = await db.ScalarAsync<long>("SELECT TOP 1 Id FROM dbo.DataSubjects ORDER BY Id");
        var eventId = await db.ScalarAsync<long>($"""
            INSERT INTO dbo.FileAuditEvents
                (FilePath, Action, SubjectId, Timestamp, MachineName, MonitoredShareId, MonitoredServerId,
                 AttributionState, CorrelationConfidence, EventKey, ClientIpAddress)
            OUTPUT inserted.Id
            VALUES (N'\\FS01\Finance\a.xlsx', N'Create', {subjectId}, '2026-01-01T10:00:00', N'FS01',
                    {db.ShareId}, {db.ServerId}, N'Matched', 0.9, @k, N'10.0.0.5')
            """, ("@k", key));
        await db.ScalarAsync<int>(
            "INSERT INTO dbo.FileAuditEventScores (FileAuditEventId, AnomalyScore, RiskLevel, IsSuspicious, ScoredOn, ModelVersion) VALUES (@id, 0.8, N'High', 1, SYSUTCDATETIME(), N'1.0'); SELECT 0",
            ("@id", eventId));

        await using var ctx = NewContext();
        var e = await ctx.FileAuditEvents
            .Include(x => x.Subject).Include(x => x.MonitoredShare).Include(x => x.MonitoredServer).Include(x => x.Score)
            .SingleAsync(x => x.EventKey == key);

        Assert.Equal(eventId, e.Id);
        Assert.Equal(@"\\FS01\Finance\a.xlsx", e.FilePath);
        Assert.False(e.PathTruncated);
        Assert.Equal(new DateTime(2026, 1, 1, 10, 0, 0), e.Timestamp);
        Assert.Equal(0.9, e.CorrelationConfidence);
        Assert.Equal("10.0.0.5", e.ClientIpAddress);
        Assert.Equal(subjectId, e.Subject.Id);
        Assert.Equal(db.ShareId, e.MonitoredShare.Id);
        Assert.Equal(db.ServerId, e.MonitoredServer.Id);
        Assert.NotNull(e.Score);
        Assert.Equal("High", e.Score.RiskLevel);
        Assert.True(e.Score.IsSuspicious);
        Assert.Empty(ctx.ChangeTracker.Entries());
    }

    [Fact]
    public async Task FileAuditEvent_SchreibenUeberDenKontext_Wirft_UndLegtNichtsAn()
    {
        var key = Guid.NewGuid().ToString("N");
        var subjectId = await db.ScalarAsync<long>("SELECT TOP 1 Id FROM dbo.DataSubjects ORDER BY Id");
        await using var ctx = NewContext();
        ctx.FileAuditEvents.Add(new FileAuditEvent
        {
            FilePath = @"\\FS01\Finance\b.xlsx",
            Action = "Create",
            SubjectId = subjectId,
            Timestamp = new DateTime(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc),
            MachineName = "FS01",
            MonitoredShareId = db.ShareId,
            MonitoredServerId = db.ServerId,
            AttributionState = "Matched",
            CorrelationConfidence = 1.0,
            EventKey = key,
        });

        await Assert.ThrowsAsync<InvalidOperationException>(() => ctx.SaveChangesAsync());
        Assert.Throws<InvalidOperationException>(() => ctx.SaveChanges());

        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", key)));
    }

    [Fact]
    public async Task KeinDrift_JedeDdlSpalte_IstGemappt_MitGleicherNullbarkeit()
    {
        await using var ctx = NewContext();
        var abweichungen = new List<string>();

        foreach (var entity in ctx.Model.GetEntityTypes())
        {
            var table = entity.GetTableName()!;
            var store = StoreObjectIdentifier.Table(table, entity.GetSchema());
            var modell = entity.GetProperties().ToDictionary(p => p.GetColumnName(store)!, p => p.IsColumnNullable(store), StringComparer.Ordinal);
            var ddl = await DdlColumnsAsync(table);

            Assert.NotEmpty(ddl);
            abweichungen.AddRange(ddl.Keys.Except(modell.Keys).Select(c => $"{table}.{c}: im DDL, nicht gemappt"));
            abweichungen.AddRange(modell.Keys.Except(ddl.Keys).Select(c => $"{table}.{c}: gemappt, nicht im DDL"));
            abweichungen.AddRange(ddl.Keys.Intersect(modell.Keys)
                .Where(c => ddl[c] != modell[c])
                .Select(c => $"{table}.{c}: Nullbarkeit DDL={ddl[c]}, Modell={modell[c]}"));
        }

        Assert.Empty(abweichungen);
    }

    [Fact]
    public async Task KeinDrift_JedeDdlTabelle_IstGemappt()
    {
        await using var ctx = NewContext();
        var gemappt = ctx.Model.GetEntityTypes().Select(e => e.GetTableName()!).ToHashSet(StringComparer.Ordinal);

        // ledger_type 1 = Verlaufstabelle eines aktualisierbaren Ledgers (hier nicht vorhanden, sicherheitshalber ausgeschlossen)
        var ddl = await SqlScript.QueryListAsync(db.ConnectionString,
            "SELECT t.name FROM sys.tables t WHERE t.schema_id = SCHEMA_ID('dbo') AND t.is_ms_shipped = 0 AND t.ledger_type <> 1");

        Assert.Empty(ddl.Except(gemappt));
    }

    /// <summary>Sichtbare Spalten (ohne versteckte Ledger-Systemspalten) mit Nullbarkeit.</summary>
    private async Task<Dictionary<string, bool>> DdlColumnsAsync(string table)
    {
        var result = new Dictionary<string, bool>(StringComparer.Ordinal);
        await using var connection = new SqlConnection(db.ConnectionString);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand("""
            SELECT c.name, c.is_nullable FROM sys.columns c
            WHERE c.object_id = OBJECT_ID(N'dbo.' + QUOTENAME(@t)) AND c.is_hidden = 0 AND c.generated_always_type = 0
            """, connection);
        cmd.Parameters.AddWithValue("@t", table);
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
            result.Add(reader.GetString(0), reader.GetBoolean(1));
        return result;
    }
}

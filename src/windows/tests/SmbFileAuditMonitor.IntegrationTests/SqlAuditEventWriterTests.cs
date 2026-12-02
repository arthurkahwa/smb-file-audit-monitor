using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>Integrationstests für den idempotenten Ledger-Insert (Spec 3b.9) und Dead-Letter (Spec 7).</summary>
[Collection(SqlCollection.Name)]
public class SqlAuditEventWriterTests(SqlServerFixture db)
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, 123, DateTimeKind.Utc);
    private readonly SqlAuditEventWriter _sut = new(db.ConnectionString);

    private async Task<long> UnknownIdAsync() =>
        await db.ScalarAsync<long>("SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = N'UNKNOWN'");

    private async Task<LedgerAuditEvent> EventAsync(string? key = null, int? shareId = null) => new(
        EventKey: key ?? Guid.NewGuid().ToString("N"),
        MachineName: "FS01",
        MonitoredServerId: db.ServerId,
        MonitoredShareId: shareId ?? db.ShareId,
        FilePath: @"D:\Shares\Finance\Report.xlsx",
        PathTruncated: false,
        OldFilePath: @"D:\Shares\Finance\Alt.xlsx",
        Action: "Rename",
        SubjectId: await UnknownIdAsync(),
        Timestamp: T0,
        AttributionState: "Ambiguous",
        CorrelationConfidence: 0.5,
        CorrelationAmbiguity: "[1,2]",
        ClientIpAddress: null);

    private Task<int> CountAsync(string key) =>
        db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", key));

    [Fact]
    public async Task WriteBatch_FuegtEinUndUebernimmtAlleFelder()
    {
        var e = await EventAsync();

        Assert.Equal(1, await _sut.WriteBatchAsync([e], CancellationToken.None));

        const string where = " FROM dbo.FileAuditEvents WHERE EventKey = @k";
        var k = ("@k", (object?)e.EventKey);
        Assert.Equal(e.FilePath, await db.ScalarAsync<string>("SELECT FilePath" + where, k));
        Assert.Equal(e.OldFilePath, await db.ScalarAsync<string>("SELECT OldFilePath" + where, k));
        Assert.Equal(e.Action, await db.ScalarAsync<string>("SELECT Action" + where, k));
        Assert.Equal(e.SubjectId, await db.ScalarAsync<long>("SELECT SubjectId" + where, k));
        Assert.Equal(e.Timestamp, await db.ScalarAsync<DateTime>("SELECT Timestamp" + where, k));
        Assert.Equal(e.AttributionState, await db.ScalarAsync<string>("SELECT AttributionState" + where, k));
        Assert.Equal(e.CorrelationConfidence, await db.ScalarAsync<double>("SELECT CorrelationConfidence" + where, k));
        Assert.Equal(e.CorrelationAmbiguity, await db.ScalarAsync<string>("SELECT CorrelationAmbiguity" + where, k));
        Assert.Equal(e.MonitoredShareId, await db.ScalarAsync<int>("SELECT MonitoredShareId" + where, k));
        Assert.False(await db.ScalarAsync<bool>("SELECT PathTruncated" + where, k));
    }

    [Fact]
    public async Task WriteBatch_Wiederholung_IstIdempotent()
    {
        var e = await EventAsync();
        await _sut.WriteBatchAsync([e], CancellationToken.None);

        Assert.Equal(0, await _sut.WriteBatchAsync([e], CancellationToken.None));
        Assert.Equal(1, await CountAsync(e.EventKey));
    }

    [Fact]
    public async Task WriteBatch_DuplikatImSelbenStapel_EineZeile()
    {
        var e = await EventAsync();

        Assert.Equal(1, await _sut.WriteBatchAsync([e, e], CancellationToken.None));
        Assert.Equal(1, await CountAsync(e.EventKey));
    }

    [Fact]
    public async Task WriteBatch_IstAtomar_FehlerhafteZeileVerhindertGesamtenStapel()
    {
        var good = await EventAsync();
        var bad = await EventAsync(shareId: -1);

        var ex = await Assert.ThrowsAsync<SqlException>(() => _sut.WriteBatchAsync([good, bad], CancellationToken.None));

        Assert.False(SqlTransientErrors.IsTransient(ex));
        Assert.Equal(0, await CountAsync(good.EventKey));
    }

    [Fact]
    public async Task Ledger_LoeschenWirdAbgewiesen()
    {
        var e = await EventAsync();
        await _sut.WriteBatchAsync([e], CancellationToken.None);

        await Assert.ThrowsAsync<SqlException>(() =>
            db.ScalarAsync<int>("DELETE FROM dbo.FileAuditEvents WHERE EventKey = @k; SELECT 0", ("@k", e.EventKey)));
        Assert.Equal(1, await CountAsync(e.EventKey));
    }

    [Fact]
    public async Task DeadLetter_SpeichertPseudonymisiertenPayload()
    {
        var ledger = await EventAsync();
        var e = new PendingAuditEvent(ledger.EventKey, ledger.MachineName, ledger.MonitoredServerId, ledger.MonitoredShareId,
            ledger.FilePath, ledger.PathTruncated, ledger.OldFilePath, ledger.Action, "UNKNOWN", ledger.Timestamp,
            ledger.AttributionState, ledger.CorrelationConfidence, null, null);
        var sink = new SqlDeadLetterSink(db.ConnectionString);

        await sink.WriteAsync(e, "FK-Verletzung", CancellationToken.None);

        var payload = await db.ScalarAsync<string>(
            "SELECT TOP 1 RawPayloadJson FROM dbo.DeadLetterEvents WHERE RawPayloadJson LIKE @p ORDER BY Id DESC",
            ("@p", $"%{e.EventKey}%"));
        Assert.Contains("\"SubjectKey\":\"UNKNOWN\"", payload, StringComparison.Ordinal);
        Assert.Equal("Pending", await db.ScalarAsync<string>(
            "SELECT TOP 1 Status FROM dbo.DeadLetterEvents WHERE RawPayloadJson LIKE @p ORDER BY Id DESC", ("@p", $"%{e.EventKey}%")));
    }
}
